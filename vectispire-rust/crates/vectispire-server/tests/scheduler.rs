//! The periodic rescan against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL) — Java's
//! `SchedulerDatabaseTest` and `SchedulerServiceTest` carried, the lease with Java's statements, the row
//! lock that makes two instances queue a target once, and the composition `main` starts. Fails without
//! the URL: a suite that skips itself reports green having checked nothing.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use vectispire_domain::instant::{Duration, Instant};
use vectispire_domain::target::{RepositoryId, ScanTarget};
use vectispire_server::AppState;
use vectispire_server::clock::Clock;
use vectispire_server::outbound::Outbound;
use vectispire_server::scheduler::run_once;
use vectispire_storage::scheduler::{Round, take_up};
use vectispire_storage::{Database, fixtures, migrate, settings};

fn now() -> Instant {
    Instant::utc(2026, 9, 1, 10, 0, 0).expect("instant")
}

struct App {
    state: AppState,
    db: Database,
}

impl App {
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::fresh_database(&url, &format!("vectispire_rust_scheduler_{name}"))
            .await
            .expect("a fresh database");
        migrate::migrate(&db).await.expect("migrate");
        let state = AppState::configured(
            db.clone(),
            Clock::fixed(now()),
            Vec::new(),
            Default::default(),
            Outbound::unrestricted(),
        )
        .expect("state");
        Self { state, db }
    }

    /// A repository with this schedule: `columns` set on the row as written.
    async fn repository(&self, url: &str, columns: &str) -> i64 {
        let id = fixtures::repository(&self.db, url, "App")
            .await
            .expect("repository");
        if !columns.is_empty() {
            self.execute(&format!(
                "update t_repository set {columns} where id = {id}"
            ))
            .await;
        }
        id
    }

    async fn execute(&self, sql: &str) {
        fixtures::execute(&self.db, sql).await.expect("statement");
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("count")
    }

    async fn scans_of(&self, repository: i64) -> i64 {
        self.count(&format!(
            "select count(*) from t_scan where repo_id = {repository}"
        ))
        .await
    }

    async fn stamp_of(&self, table: &str, id: i64) -> Option<String> {
        fixtures::texts(
            &self.db,
            &format!(
                "select cast(last_scheduled_scan_at as char(32)) from {table} where id = {id} and last_scheduled_scan_at is not null"
            ),
        )
        .await
        .expect("stamp")
        .into_iter()
        .next()
    }

    async fn tick(&self, holder: &str, at: Instant) -> usize {
        run_once(&self.state, holder, at).await
    }
}

#[tokio::test]
async fn a_due_target_is_queued_once_as_a_manual_scan_would_be() {
    let app = App::new("queued").await;
    let repository = app
        .repository(
            "https://github.com/org/app.git",
            "scan_interval_minutes = 60, branch = 'develop', sub_path = 'services/api', required_agent_label = 'linux'",
        )
        .await;
    assert_eq!(app.tick("a", now()).await, 1);
    assert_eq!(
        fixtures::pairs(
            &app.db,
            &format!(
                "select concat(branch, '|', coalesce(sub_path, '-'), '|', coalesce(required_agent_label, '-')), status
                   from t_scan where repo_id = {repository}"
            )
        )
        .await
        .expect("scan"),
        vec![(
            "develop|services/api|linux".to_owned(),
            "pending".to_owned()
        )]
    );
    assert!(app.stamp_of("t_repository", repository).await.is_some());
    // The second tick adds nothing: the target was stamped, and its scan waits.
    assert_eq!(app.tick("a", now() + Duration::minutes(1)).await, 0);
    assert_eq!(app.scans_of(repository).await, 1);
}

#[tokio::test]
async fn a_target_whose_scan_is_under_way_is_stamped_and_not_doubled() {
    let app = App::new("under_way").await;
    let repository = app
        .repository(
            "https://github.com/org/app.git",
            "scan_interval_minutes = 60",
        )
        .await;
    fixtures::scan(&app.db, repository, "scanning", now() - Duration::hours(3))
        .await
        .expect("running");
    assert_eq!(app.tick("a", now()).await, 0);
    assert_eq!(app.scans_of(repository).await, 1);
    // Stamped anyway: otherwise a dragging scan's target is reconsidered on every tick.
    assert!(app.stamp_of("t_repository", repository).await.is_some());
}

#[tokio::test]
async fn an_undue_target_is_left_alone() {
    let app = App::new("undue").await;
    let repository = app
        .repository(
            "https://github.com/org/app.git",
            "scan_interval_minutes = 60, last_scheduled_scan_at = '2026-09-01 09:30:00'",
        )
        .await;
    let before = app.stamp_of("t_repository", repository).await;
    assert_eq!(app.tick("a", now()).await, 0);
    assert_eq!(app.scans_of(repository).await, 0);
    assert_eq!(app.stamp_of("t_repository", repository).await, before);
    // Once the hour has elapsed, it is due.
    assert_eq!(app.tick("a", now() + Duration::minutes(30)).await, 1);
}

#[tokio::test]
async fn no_schedule_is_the_default_week_and_manual_only_is_never() {
    let app = App::new("default").await;
    // No row for the setting: the catalogue's seven days, and a target never taken up is due at once.
    let unscheduled = app.repository("https://github.com/org/a.git", "").await;
    let manual = app
        .repository(
            "https://github.com/org/b.git",
            "scan_manual_only = true, scan_cron = '0 2 * * *', scan_interval_minutes = 60",
        )
        .await;
    let image = fixtures::container(&app.db, "nginx", "1.27")
        .await
        .expect("image");
    assert_eq!(app.tick("a", now()).await, 2);
    assert_eq!(app.scans_of(unscheduled).await, 1);
    assert_eq!(app.scans_of(manual).await, 0);
    assert_eq!(
        fixtures::pairs(
            &app.db,
            &format!("select branch, status from t_scan where container_id = {image}")
        )
        .await
        .expect("image scan"),
        vec![("n/a".to_owned(), "pending".to_owned())]
    );
    assert!(app.stamp_of("t_container", image).await.is_some());

    // A default of zero leaves a target with no schedule of its own alone.
    let app = App::new("no_default").await;
    settings::put(&app.db, "scan_default_interval_days", "0")
        .await
        .expect("setting");
    let unscheduled = app.repository("https://github.com/org/a.git", "").await;
    assert_eq!(app.tick("a", now()).await, 0);
    assert_eq!(app.scans_of(unscheduled).await, 0);
}

#[tokio::test]
async fn a_missed_night_is_caught_up_once_and_a_broken_cron_never_runs() {
    let app = App::new("cron").await;
    // Last taken up three nights ago at two: three occurrences passed, one scan.
    let nightly = app
        .repository(
            "https://github.com/org/a.git",
            "scan_cron = '0 2 * * *', scan_interval_minutes = 5, last_scheduled_scan_at = '2026-08-29 02:00:00'",
        )
        .await;
    // Unreadable: not "fall back to the interval" — never.
    let broken = app
        .repository(
            "https://github.com/org/b.git",
            "scan_cron = 'nightly', scan_interval_minutes = 5",
        )
        .await;
    assert_eq!(app.tick("a", now()).await, 1);
    assert_eq!(app.scans_of(nightly).await, 1);
    assert_eq!(app.scans_of(broken).await, 0);
    app.execute(&format!(
        "update t_scan set status = 'completed' where repo_id = {nightly}"
    ))
    .await;
    // Not again before tomorrow two o'clock, interval of five minutes or not.
    assert_eq!(app.tick("a", now() + Duration::hours(15)).await, 0);
    assert_eq!(
        app.tick("a", Instant::utc(2026, 9, 2, 2, 0, 0).expect("instant"))
            .await,
        1
    );
}

#[tokio::test]
async fn only_the_lease_holder_schedules() {
    let app = App::new("lease").await;
    let first = app
        .repository("https://github.com/org/a.git", "scan_interval_minutes = 60")
        .await;
    assert_eq!(app.tick("a", now()).await, 1);
    let second = app
        .repository("https://github.com/org/b.git", "scan_interval_minutes = 60")
        .await;
    // "a" holds the lease for three minutes: "b" queues nothing meanwhile.
    assert_eq!(app.tick("b", now() + Duration::minutes(1)).await, 0);
    assert_eq!(app.scans_of(second).await, 0);
    // "a" renews; once it stops and the lease lapses, "b" takes over.
    assert_eq!(app.tick("a", now() + Duration::minutes(2)).await, 1);
    let third = app
        .repository("https://github.com/org/c.git", "scan_interval_minutes = 60")
        .await;
    assert_eq!(app.tick("b", now() + Duration::minutes(4)).await, 0);
    assert_eq!(app.tick("b", now() + Duration::minutes(6)).await, 1);
    assert_eq!(app.scans_of(third).await, 1);
    assert_eq!(app.scans_of(first).await, 1);
    assert_eq!(
        fixtures::texts(
            &app.db,
            "select holder from t_leader_lease where name = 'scheduler'"
        )
        .await
        .expect("holder"),
        vec!["b".to_owned()]
    );

    // A Java control plane holding it, unexpired: this instance schedules nothing. Released (both columns
    // null, as Java's shutdown leaves it): taken.
    let app = App::new("lease_java").await;
    app.execute(
        "insert into t_leader_lease (name, holder, acquired_at, expires_at, updated_at)
         values ('scheduler', 'java-instance', '2026-09-01 09:59:00', '2026-09-01 10:02:00', '2026-09-01 09:59:00')",
    )
    .await;
    let target = app
        .repository("https://github.com/org/a.git", "scan_interval_minutes = 60")
        .await;
    assert_eq!(app.tick("rust", now()).await, 0);
    assert_eq!(app.scans_of(target).await, 0);
    app.execute(
        "update t_leader_lease set holder = null, expires_at = null where name = 'scheduler'",
    )
    .await;
    assert_eq!(app.tick("rust", now()).await, 1);
}

/// Two instances that both believe themselves leader — a lease lapsed mid-tick, or this build beside
/// another — queue a target once: the second waits on the row and finds the first one's stamp. Java,
/// which reads then writes with no lock, has only the lease.
#[tokio::test]
async fn a_target_taken_up_meanwhile_is_not_queued_again() {
    let app = App::new("row_lock").await;
    let repository = app
        .repository("https://github.com/org/a.git", "scan_interval_minutes = 60")
        .await;
    // The other instance has the row and has stamped it, uncommitted (its scan already done, so the queue
    // check alone would not stop a second).
    let other = fixtures::held_statement(
        &app.db,
        &format!(
            "update t_repository set last_scheduled_scan_at = '2026-09-01 10:00:00' where id = {repository}"
        ),
    )
    .await
    .expect("held");
    let db = app.db.clone();
    let racing = tokio::spawn(async move {
        take_up(
            &db,
            ScanTarget::Repository(RepositoryId(repository)),
            Duration::days(7),
            now(),
        )
        .await
    });
    let mut waited = false;
    for _ in 0..200 {
        if fixtures::lock_waits(&app.db).await.expect("waits") > 0 {
            waited = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(waited, "the second instance never waited on the row");
    other.commit().await.expect("commit");
    assert_eq!(racing.await.expect("join").expect("take up"), Round::NotDue);
    assert_eq!(app.scans_of(repository).await, 0);
}

/// The composition, not the function: what `main` starts queues a scheduled scan. Java's scheduler stayed
/// unwired for releases while its tests passed — only starting the tasks can see that.
#[tokio::test]
async fn the_maintenance_the_binary_starts_queues_a_scheduled_scan() {
    let app = App::new("maintenance").await;
    let repository = app
        .repository("https://github.com/org/a.git", "scan_interval_minutes = 60")
        .await;
    let jobs = vectispire_server::maintenance::spawn(&app.state);
    let mut queued = false;
    for _ in 0..100 {
        if app.scans_of(repository).await == 1 {
            queued = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    for job in jobs {
        job.handle.abort();
    }
    assert!(queued, "the started tasks never queued the due target");
}
