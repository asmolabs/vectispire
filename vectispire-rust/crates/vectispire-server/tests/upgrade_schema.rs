//! `vectispire upgrade-schema`, the binary run as an operator runs it (`VECTISPIRE_TEST_DB_URL`, MySQL or
//! PostgreSQL): the schema owner's job that applies a version's migrations and exits, so that the owner's
//! account never serves. It migrates an empty database to this build's last version and says which, does
//! nothing the second time, refuses a Java database without touching it, and exits without connecting on an
//! argument or a setting it refuses. Fails without the URL: a suite that skips itself checks nothing.

#![expect(clippy::expect_used)]

use std::process::{Command, Output};
use vectispire_storage::{Database, fixtures, migrate};

fn server_url() -> String {
    std::env::var("VECTISPIRE_TEST_DB_URL").expect(
        "VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one",
    )
}

fn name(case: &str) -> String {
    format!("vectispire_rust_upgrade_schema_{case}")
}

/// The binary with only the variables given: nothing of the machine's `VECTISPIRE_*` reaches it.
fn upgrade_schema(arguments: &[&str], vars: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vectispire"))
        .arg("upgrade-schema")
        .args(arguments)
        .env_clear()
        .envs(vars.iter().copied())
        .output()
        .expect("the binary runs")
}

/// Its log, without the instant each line starts with.
fn lines(output: &Output) -> Vec<String> {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| {
            line.split_once(' ')
                .map_or(line, |(_, rest)| rest)
                .to_owned()
        })
        .collect()
}

async fn tables(db: &Database) -> i64 {
    migrate::count_tables(db).await.expect("count")
}

#[tokio::test]
async fn an_empty_database_is_brought_to_this_build_s_schema_and_left_there() {
    let url = server_url();
    let db = fixtures::fresh_database(&url, &name("empty"))
        .await
        .expect("fresh database");
    let target = fixtures::database_url(&url, &name("empty")).expect("url");
    let versions: Vec<u32> = migrate::migrations(db.engine())
        .expect("migrations")
        .iter()
        .map(|m| m.version)
        .collect();
    let last = versions.iter().max().expect("a baseline at least");

    let first = upgrade_schema(&[], &[("VECTISPIRE_DB_URL", &target)]);
    assert_eq!(first.status.code(), Some(0), "{first:?}");
    assert_eq!(
        lines(&first),
        vec![format!(
            "upgrade-schema: schema up to date at version {last}: applied {versions:?}"
        )]
    );
    migrate::check_current(&db)
        .await
        .expect("the history a start accepts, nothing pending");

    // An upgrade with nothing new: the history read, nothing written, the same version said.
    let again = upgrade_schema(&[], &[("VECTISPIRE_DB_URL", &target)]);
    assert_eq!(again.status.code(), Some(0), "{again:?}");
    assert_eq!(
        lines(&again),
        vec![format!(
            "upgrade-schema: schema up to date at version {last}: nothing to apply"
        )]
    );
    assert!(
        !String::from_utf8_lossy(&first.stdout).contains("rust-test"),
        "no password on the log"
    );
}

#[tokio::test]
async fn a_java_database_is_refused_and_left_as_it_was() {
    let url = server_url();
    let java = fixtures::java_database(&url, &name("java"))
        .await
        .expect("java database");
    let before = tables(&java).await;
    let output = upgrade_schema(
        &[],
        &[(
            "VECTISPIRE_DB_URL",
            &fixtures::database_url(&url, &name("java")).expect("url"),
        )],
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let log = lines(&output).join("\n");
    assert!(
        log.starts_with("upgrade-schema: the schema was not brought up to date: ")
            && log.contains("vectispire migrate --from"),
        "{log}"
    );
    assert_eq!(
        tables(&java).await,
        before,
        "no history created beside Flyway's"
    );
}

/// Refused before connecting: an empty database stays empty, so the refusal is the argument's and the
/// setting's, never the database's.
#[tokio::test]
async fn an_argument_or_a_refused_setting_stops_it_before_it_connects() {
    let url = server_url();
    let db = fixtures::fresh_database(&url, &name("refused"))
        .await
        .expect("fresh database");
    let target = fixtures::database_url(&url, &name("refused")).expect("url");

    // `--from` is the conversion's: the two commands are not to be mistaken for each other.
    let argument = upgrade_schema(&["--from", &target], &[("VECTISPIRE_DB_URL", &target)]);
    assert_eq!(argument.status.code(), Some(2), "{argument:?}");
    assert_eq!(
        lines(&argument),
        vec![
            "upgrade-schema: \"--from\" is not understood: `vectispire upgrade-schema` takes no argument, the database is VECTISPIRE_DB_URL with VECTISPIRE_DB_USER and VECTISPIRE_DB_PASSWORD (or VECTISPIRE_DB_PASSWORD_FILE)"
                .to_owned()
        ]
    );

    // The same database, with an option the URL translation does not apply: named, and nothing done.
    let refused_url = format!("{target}?connectTimeout=5");
    let setting = upgrade_schema(&[], &[("VECTISPIRE_DB_URL", &refused_url)]);
    assert_eq!(setting.status.code(), Some(2), "{setting:?}");
    let log = lines(&setting).join("\n");
    assert!(
        log.starts_with("upgrade-schema: VECTISPIRE_DB_URL") && log.ends_with(": nothing was done"),
        "{log}"
    );
    assert_eq!(tables(&db).await, 0, "nothing was migrated");
}

#[tokio::test]
async fn a_database_that_does_not_answer_fails_it() {
    let url = server_url();
    // The server's own scheme and credentials, on a port nothing listens on.
    let scheme = url.split_once("://").map_or("mysql", |(scheme, _)| scheme);
    let unreachable = format!("{scheme}://nobody:nothing@127.0.0.1:1/vectispire");
    let output = upgrade_schema(&[], &[("VECTISPIRE_DB_URL", &unreachable)]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let log = lines(&output).join("\n");
    assert!(
        log.starts_with("upgrade-schema: the schema was not brought up to date: ")
            && !log.contains("nothing@"),
        "{log}"
    );
}
