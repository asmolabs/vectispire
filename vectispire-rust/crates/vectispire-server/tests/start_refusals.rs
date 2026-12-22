//! The binary started as an operator starts it, with a configuration it must refuse: it exits before
//! connecting to anything, naming the setting — so this suite needs no database. A start that is accepted would
//! go on to connect, which is the database suites' to exercise (`tests/http.rs`), never this one's.
//!
//! The unit tests of `config` prove the reading; these prove `main` acts on it — that a refused configuration
//! stops the process rather than being logged and served past, as the missing `ENCRYPTION_KEY` once was.

#![expect(clippy::expect_used)]

use std::process::{Command, Output};

/// A key in the recommended form: 32 bytes, base64.
const KEY: &str = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=";
/// Never contacted: every case below is refused before the first connection.
const DB: &str = "jdbc:mysql://127.0.0.1:1/vectispire";

/// `vectispire` with only the variables given: nothing of the machine's `VECTISPIRE_*` reaches it.
fn start(vars: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vectispire"))
        .env_clear()
        .envs(vars.iter().copied())
        .output()
        .expect("the binary runs")
}

fn refused_naming(vars: &[(&str, &str)], sentence: &str) {
    let output = start(vars);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{vars:?} started: {stderr}");
    assert!(
        stderr.contains(sentence),
        "{vars:?}: expected {sentence:?} in {stderr}"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("schema up to date"),
        "{vars:?} reached the database"
    );
}

#[test]
fn no_key_that_seals_stops_the_start_and_says_how_to_make_one() {
    let how = "generate one with `openssl rand -base64 32`";
    refused_naming(
        &[("VECTISPIRE_DB_URL", DB)],
        &format!("ENCRYPTION_KEY: is not set: {how}"),
    );
    refused_naming(
        &[("VECTISPIRE_DB_URL", DB), ("ENCRYPTION_KEY", "")],
        &format!("ENCRYPTION_KEY: is empty: {how}"),
    );
    refused_naming(
        &[
            ("VECTISPIRE_DB_URL", DB),
            (
                "ENCRYPTION_KEY_FILE",
                "/nonexistent/vectispire/encryption_key",
            ),
        ],
        "ENCRYPTION_KEY: ENCRYPTION_KEY_FILE names \"/nonexistent/vectispire/encryption_key\"",
    );
    refused_naming(
        &[
            ("VECTISPIRE_DB_URL", DB),
            ("VECTISPIRE_PREVIOUS_ENCRYPTION_KEYS", KEY),
        ],
        "they seal nothing",
    );
    refused_naming(
        &[
            ("VECTISPIRE_DB_URL", DB),
            ("ENCRYPTION_KEY", "CHANGE_ME_generate_with_openssl_rand"),
        ],
        "ENCRYPTION_KEY: it is a template's placeholder",
    );
}

#[test]
fn no_database_url_stops_the_start() {
    refused_naming(
        &[("ENCRYPTION_KEY", KEY)],
        "VECTISPIRE_DB_URL: is not set: name the database",
    );
    refused_naming(
        &[("ENCRYPTION_KEY", KEY), ("VECTISPIRE_DB_URL", "  ")],
        "VECTISPIRE_DB_URL: is not set",
    );
}

#[test]
fn a_pool_out_of_bounds_stops_the_start() {
    for size in ["0", "1001", "many"] {
        refused_naming(
            &[
                ("ENCRYPTION_KEY", KEY),
                ("VECTISPIRE_DB_URL", DB),
                ("VECTISPIRE_DB_POOL_SIZE", size),
            ],
            "VECTISPIRE_DB_POOL_SIZE: ",
        );
    }
}

/// Both `vectispire reseal-secrets` and `vectispire migrate` resolve a DNS-hostname Vault Transit endpoint
/// (`http://localhost:<port>`) through the system resolver, and refuse to send Vault requests to a reserved
/// database endpoint even when the database is written as `127.0.0.1:<port>` and Vault as `localhost:<port>`.
#[test]
fn subcommands_resolve_dns_hostname_vault_and_refuse_reserved_database_endpoints() {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = TcpListener::bind("127.0.0.1:0").expect("ephemeral port");
    let port = listener.local_addr().expect("addr").port();
    listener.set_nonblocking(false).expect("blocking");
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&requests);
    let server = std::thread::spawn(move || {
        let body = r#"{"data":{"derived":true,"latest_version":1}}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        while let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0_u8; 1024];
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            seen.fetch_add(1, Ordering::SeqCst);
            let _ = stream.write_all(response.as_bytes());
        }
    });

    let vault_url = format!("http://localhost:{port}");
    let run_subcommand = |args: &[&str], vars: &[(&str, &str)]| -> Output {
        Command::new(env!("CARGO_BIN_EXE_vectispire"))
            .args(args)
            .env_clear()
            .envs(vars.iter().copied())
            .output()
            .expect("the binary runs")
    };

    // 1. Reserved DB port matches `http://localhost:<port>`: refused by the outbound guard before any TCP connect.
    let reserved_db = format!("jdbc:mysql://127.0.0.1:{port}/vectispire");
    let reseal_refused = run_subcommand(
        &["reseal-secrets", "--check"],
        &[
            ("VECTISPIRE_DB_URL", &reserved_db),
            ("VECTISPIRE_DB_USER", "v"),
            ("VECTISPIRE_DB_PASSWORD", "p"),
            ("VECTISPIRE_ENCRYPTION_KMS_TYPE", "vault"),
            ("VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT", &vault_url),
            ("VECTISPIRE_ENCRYPTION_VAULT_TOKEN", "hvs.test-token"),
        ],
    );
    assert!(!reseal_refused.status.success());
    let reseal_out = String::from_utf8_lossy(&reseal_refused.stdout);
    assert!(
        reseal_out.contains("is the database, which no setting may send requests to."),
        "{reseal_out}"
    );
    assert_eq!(
        requests.load(Ordering::SeqCst),
        0,
        "reserved DB port must never be contacted"
    );

    let migrate_refused = run_subcommand(
        &["migrate", "--from", DB, "--to", &reserved_db],
        &[
            ("VECTISPIRE_MIGRATE_FROM_USER", "v"),
            ("VECTISPIRE_MIGRATE_FROM_PASSWORD", "p"),
            ("VECTISPIRE_MIGRATE_TO_USER", "v"),
            ("VECTISPIRE_MIGRATE_TO_PASSWORD", "p"),
            ("VECTISPIRE_ENCRYPTION_KMS_TYPE", "vault"),
            ("VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT", &vault_url),
            ("VECTISPIRE_ENCRYPTION_VAULT_TOKEN", "hvs.test-token"),
        ],
    );
    assert_eq!(migrate_refused.status.code(), Some(2));
    let migrate_out = String::from_utf8_lossy(&migrate_refused.stdout);
    assert!(
        migrate_out.contains("is the database, which no setting may send requests to."),
        "{migrate_out}"
    );
    assert_eq!(
        requests.load(Ordering::SeqCst),
        0,
        "reserved `--to` DB port must never be contacted"
    );

    // 2. Non-reserved DB port (`127.0.0.1:1`): `http://localhost:<port>` resolves via DNS, reaches the listener,
    //    passes `Transit::start`, and only then stops on the unreachable `127.0.0.1:1` database.
    let reseal_resolved = run_subcommand(
        &["reseal-secrets", "--check"],
        &[
            ("VECTISPIRE_DB_URL", DB),
            ("VECTISPIRE_DB_USER", "v"),
            ("VECTISPIRE_DB_PASSWORD", "p"),
            ("VECTISPIRE_ENCRYPTION_KMS_TYPE", "vault"),
            ("VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT", &vault_url),
            ("VECTISPIRE_ENCRYPTION_VAULT_TOKEN", "hvs.test-token"),
        ],
    );
    let reseal_resolved_out = String::from_utf8_lossy(&reseal_resolved.stdout);
    assert!(
        reseal_resolved_out.contains("the database cannot be reached"),
        "Vault Transit over localhost succeeded and reached DB connect: {reseal_resolved_out}"
    );
    assert_eq!(requests.load(Ordering::SeqCst), 1);

    let migrate_resolved = run_subcommand(
        &[
            "migrate",
            "--from",
            DB,
            "--to",
            "jdbc:mysql://127.0.0.1:2/vectispire",
        ],
        &[
            ("VECTISPIRE_MIGRATE_FROM_USER", "v"),
            ("VECTISPIRE_MIGRATE_FROM_PASSWORD", "p"),
            ("VECTISPIRE_MIGRATE_TO_USER", "v"),
            ("VECTISPIRE_MIGRATE_TO_PASSWORD", "p"),
            ("VECTISPIRE_ENCRYPTION_KMS_TYPE", "vault"),
            ("VECTISPIRE_ENCRYPTION_VAULT_ENDPOINT", &vault_url),
            ("VECTISPIRE_ENCRYPTION_VAULT_TOKEN", "hvs.test-token"),
        ],
    );
    let migrate_resolved_out = String::from_utf8_lossy(&migrate_resolved.stdout);
    assert!(
        migrate_resolved_out.contains("the source cannot be reached"),
        "Vault Transit over localhost succeeded and reached source DB connect: {migrate_resolved_out}"
    );
    assert_eq!(requests.load(Ordering::SeqCst), 2);

    // Close the listener loop cleanly with a zero-byte connect.
    let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    let _ = server.join();
}
