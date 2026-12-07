//! The scheduled KEV and EPSS synchronisations — Java's `KevCatalogueSyncTask`, `EpssScoresSyncTask`,
//! `ThreatIntelFeedService.syncIfDue` and `syncEpssIfDue`, and their tests in `ThreatIntelFeedRoutesTest`
//! and `EpssSyncRoutesTest`: due once the feed is stale, once across instances, a failure retried after the
//! retry interval and not by every turn, audited as the schedule's — and started by the composition the
//! binary starts, against a feed server on this machine.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{Answer, FakeServer};
use serde_json::json;
use vectispire_domain::instant::{Duration, Instant};
use vectispire_domain::outbound::Policy;
use vectispire_domain::threat_intel::{EPSS_FRESHNESS, FeedState, KEV_FRESHNESS};
use vectispire_server::AppState;
use vectispire_server::clock::Clock;
use vectispire_server::threat_feeds::{self, FeedSchedule, FeedSources};
use vectispire_storage::{Database, fixtures, threat_feeds as store};

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

async fn database(name: &str) -> Database {
    let url = std::env::var("VECTISPIRE_TEST_DB_URL").expect(
        "VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one",
    );

    fixtures::migrated_database(&url, &format!("vectispire_rust_feeds_{name}"))
        .await
        .expect("a fresh database")
}

/// An instance on `db`, reading both feeds from `server` — `kev` and `epss` the paths it asks.
fn instance(db: &Database, server: &FakeServer, kev: &str, epss: &str) -> AppState {
    AppState::new(db.clone(), Clock::fixed(now()), Vec::new())
        .expect("state")
        .with_threat_feeds(FeedSources {
            kev_url: format!("{}{kev}", server.origin()),
            kev_policy: Policy::InternalAllowed,
            epss_url: format!("{}{epss}", server.origin()),
            epss_policy: Policy::InternalAllowed,
            schedule: FeedSchedule {
                first_turn_after: std::time::Duration::ZERO,
                every: std::time::Duration::from_secs(3600),
            },
        })
        .expect("feeds")
}

fn epss_file() -> String {
    let mut text =
        "#model_version:v2025.03.14,score_date:2026-06-01\ncve,epss,percentile\n".to_owned();
    for i in 0..100_000 {
        text.push_str(&format!("CVE-2020-{:05},0.00043,0.1\n", 10_000 + i));
    }
    text.push_str("CVE-2021-44228,0.97,0.99\n");
    text
}

/// CISA's catalogue at `/kev.json` and FIRST's file at `/epss`; anything else is missing.
async fn feeds() -> FakeServer {
    let file = epss_file();
    FakeServer::start(move |seen| match seen.target.as_str() {
        "/kev.json" => Answer::json(
            200,
            json!({
                "catalogVersion": "2026.06.01", "dateReleased": "2026-06-01T00:00:00.000Z", "count": 1,
                "vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}]
            }),
        ),
        "/epss" => Answer {
            status: 200,
            headers: Vec::new(),
            body: file.clone(),
        },
        _ => Answer::json(404, json!({})),
    })
    .await
}

fn asked(server: &FakeServer, path: &str) -> usize {
    server
        .requests()
        .iter()
        .filter(|seen| seen.target == path)
        .count()
}

async fn schedule_entries(db: &Database) -> Vec<String> {
    fixtures::texts(
        db,
        "select description from t_audit_log where operation_type = 'THREAT_INTEL_SYNCED' and user_id = 'system' order by id",
    )
    .await
    .expect("audit")
}

#[tokio::test]
async fn the_maintenance_the_binary_starts_synchronises_both_feeds() {
    let db = database("composition").await;
    let server = feeds().await;
    let state = instance(&db, &server, "/kev.json", "/epss");

    let jobs = vectispire_server::maintenance::spawn(&state);
    assert!(
        jobs.iter().any(|job| job.name == "threat-feeds"),
        "the composition starts no threat-feed schedule"
    );
    let mut synced = None;
    for _ in 0..200 {
        let status = store::status(&db, now()).await.expect("status");
        // The audit entry follows the sync's commit: stopping the tasks on the states alone could cut
        // the second feed's entry off.
        if status.status == FeedState::Synced
            && status.epss.status == FeedState::Synced
            && schedule_entries(&db).await.len() == 2
        {
            synced = Some(status);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    for job in jobs {
        job.handle.abort();
    }
    let status = synced.expect("the started schedule never synchronised both feeds");
    assert_eq!(status.total_kev, 1);
    assert_eq!(status.epss.model_version.as_deref(), Some("v2025.03.14"));
    let entries = schedule_entries(&db).await;
    assert_eq!(entries.len(), 2, "{entries:?}");
    for feed in [
        "CISA KEV catalogue synchronized from the maintenance schedule",
        "EPSS scores synchronized from the maintenance schedule",
    ] {
        assert!(
            entries.iter().any(|entry| entry.starts_with(feed)),
            "{entries:?}"
        );
    }
}

#[tokio::test]
async fn two_instances_asking_in_one_turn_synchronise_each_feed_once() {
    let db = database("once").await;
    let server = feeds().await;
    let first = instance(&db, &server, "/kev.json", "/epss");
    let second = instance(&db, &server, "/kev.json", "/epss");

    // Another instance won this turn's claims and is still fetching: nothing synchronised yet, the attempt
    // marked. The claim's own condition is what keeps this instance off, whatever the timing.
    assert!(
        store::kev_claim_scheduled(&db, now(), KEV_FRESHNESS)
            .await
            .expect("claim")
    );
    assert!(
        store::epss_claim_scheduled(
            &db,
            42,
            now(),
            now() + Duration::minutes(30),
            EPSS_FRESHNESS
        )
        .await
        .expect("claim")
        .is_some()
    );
    assert!(threat_feeds::sync_kev_if_due(&second).await.is_none());
    assert!(threat_feeds::sync_epss_if_due(&second).await.is_none());
    assert_eq!(asked(&server, "/kev.json") + asked(&server, "/epss"), 0);
    // That instance died with its claims: the next turn after the retry intervals takes them up.
    for state in [&first, &second] {
        state.clock.advance(Duration::minutes(51));
    }

    let (a, b) = tokio::join!(
        threat_feeds::sync_kev_if_due(&first),
        threat_feeds::sync_kev_if_due(&second)
    );
    assert_eq!(
        usize::from(a.is_some()) + usize::from(b.is_some()),
        1,
        "{a:?} {b:?}"
    );
    assert_eq!(a.or(b).expect("one synchronised").status, FeedState::Synced);
    assert_eq!(asked(&server, "/kev.json"), 1);

    let (a, b) = tokio::join!(
        threat_feeds::sync_epss_if_due(&first),
        threat_feeds::sync_epss_if_due(&second)
    );
    assert_eq!(
        usize::from(a.is_some()) + usize::from(b.is_some()),
        1,
        "{a:?} {b:?}"
    );
    assert_eq!(a.or(b).expect("one synchronised").status, FeedState::Synced);
    assert_eq!(asked(&server, "/epss"), 1);
    assert_eq!(schedule_entries(&db).await.len(), 2);

    // The next turn — or another instance's — finds both fresh and does nothing, until each is stale.
    for state in [&first, &second] {
        state
            .clock
            .advance(Duration::hours(5) + Duration::minutes(59));
    }
    assert!(threat_feeds::sync_kev_if_due(&first).await.is_none());
    assert!(threat_feeds::sync_epss_if_due(&second).await.is_none());
    for state in [&first, &second] {
        state.clock.advance(Duration::minutes(2));
    }
    assert_eq!(
        threat_feeds::sync_kev_if_due(&second)
            .await
            .expect("six hours old: due")
            .status,
        FeedState::Synced
    );
    assert!(
        threat_feeds::sync_epss_if_due(&first).await.is_none(),
        "the file is read daily"
    );
    for state in [&first, &second] {
        state.clock.advance(Duration::hours(17));
    }
    assert!(threat_feeds::sync_epss_if_due(&first).await.is_some());
    assert_eq!(asked(&server, "/kev.json"), 2);
    assert_eq!(asked(&server, "/epss"), 2);
}

#[tokio::test]
async fn a_failed_scheduled_attempt_waits_for_the_retry_interval() {
    let db = database("retry").await;
    let server = feeds().await;
    let state = instance(&db, &server, "/gone.json", "/gone.csv");

    let kev = threat_feeds::sync_kev_if_due(&state)
        .await
        .expect("never synchronised: due");
    assert_eq!(kev.status, FeedState::Failed);
    let epss = threat_feeds::sync_epss_if_due(&state)
        .await
        .expect("never synchronised: due");
    assert_eq!(epss.status, FeedState::Failed);
    let entries = schedule_entries(&db).await;
    assert_eq!(entries.len(), 2, "{entries:?}");
    for feed in [
        "CISA KEV catalogue synchronization from the maintenance schedule failed",
        "EPSS scores synchronization from the maintenance schedule failed",
    ] {
        assert!(
            entries.iter().any(|entry| entry.starts_with(feed)),
            "{entries:?}"
        );
    }

    // Not by every turn.
    assert!(threat_feeds::sync_kev_if_due(&state).await.is_none());
    assert!(threat_feeds::sync_epss_if_due(&state).await.is_none());
    state.clock.advance(Duration::minutes(29));
    assert!(threat_feeds::sync_kev_if_due(&state).await.is_none());
    state.clock.advance(Duration::minutes(2));
    assert_eq!(
        threat_feeds::sync_kev_if_due(&state)
            .await
            .expect("half an hour after the failure: due again")
            .status,
        FeedState::Failed
    );
    assert!(
        threat_feeds::sync_epss_if_due(&state).await.is_none(),
        "the file waits fifty minutes"
    );
    state.clock.advance(Duration::minutes(20));
    assert!(threat_feeds::sync_epss_if_due(&state).await.is_some());
    assert_eq!(asked(&server, "/gone.json"), 2);
    assert_eq!(asked(&server, "/gone.csv"), 2);
    assert_eq!(schedule_entries(&db).await.len(), 4);
}

#[tokio::test]
async fn a_lead_who_just_synchronised_leaves_the_schedule_nothing_to_do() {
    let db = database("after_demand").await;
    let server = feeds().await;
    let state = instance(&db, &server, "/kev.json", "/epss");
    threat_feeds::sync(
        &state,
        |description| {
            vectispire_storage::audit::Record::new(
                vectispire_domain::audit::AuditOperation::ThreatIntelSynced,
                "threat_intel",
                description,
            )
            .by("lead")
        },
        vectispire_domain::threat_intel::Origin::ThreatIntelligenceScreen,
    )
    .await;
    assert!(threat_feeds::sync_kev_if_due(&state).await.is_none());
    assert!(threat_feeds::sync_epss_if_due(&state).await.is_none());
    assert_eq!(asked(&server, "/kev.json"), 1);
    assert_eq!(asked(&server, "/epss"), 1);
    assert!(schedule_entries(&db).await.is_empty());
}
