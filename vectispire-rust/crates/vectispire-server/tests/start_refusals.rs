//! The binary started as an operator starts it, with a configuration it must refuse: it exits before
//! connecting to anything, naming the setting — so this suite needs no database. A start that is accepted would
//! go on to connect, which is the database suites' to exercise (`tests/http.rs`), never this one's.
//!
//! The unit tests of `config` prove the reading; these prove `main` acts on it — that a refused configuration
//! stops the process rather than being logged and served past, as the missing `ENCRYPTION_KEY` once was.

#![allow(clippy::expect_used)]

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
