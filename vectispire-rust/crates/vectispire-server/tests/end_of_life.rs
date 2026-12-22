//! The end-of-life step against a catalogue served on 127.0.0.1 — Java's `EndOfLifeServiceTest` (its
//! fetching half: the outage, the partial pass, the caches) and `ScanIngestorTest`'s end-of-life cases at
//! the step's level: **a lookup that failed is `None`, never `Some(vec![])`**, which would declare the
//! type examined and resolve its backlog.
//!
//! **A server, not a mock**: the requests go through the guard and the pinned sender as a deployment's do.
//! The catalogue's host is `endoflife.invalid` (RFC 2606: resolves nowhere), which the test's guard
//! resolves to loopback; had the system resolver been asked, nothing would arrive. The production lookup
//! (`EndOfLifeLookup::endoflife_date`) asks under `PublicOnly`, which refuses that loopback — the last
//! test shows the refusal is the guard's.
//!
//! The settings' half (`prepare::prepare` reading `eol_detection_enabled`, `eol_warn_days` and
//! `license_blocklist`) runs against a real database under `--features db-tests`.

#![expect(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vectispire_domain::end_of_life::{Detection, WarningWindow};
use vectispire_domain::issue::Severity;
use vectispire_domain::outbound::{Guard, Policy, ResolveWith};
use vectispire_domain::scan_artifacts::ScanArtifacts;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::outbound::{OutboundGuard, SharedResolver};
use vectispire_server::pinned::OutboundJson;
use vectispire_server::prepare::end_of_life::EndOfLifeLookup;
use vectispire_server::prepare::end_of_life_step;

const HOST: &str = "endoflife.invalid";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const INDEX: &str = "/api/v1/identifiers/purl/";

/// `EndOfLifeServiceTest.NOW`.
fn now() -> Instant {
    Instant::utc(2026, 8, 18, 12, 0, 0).expect("instant")
}

/// Detection on, the default window.
const ON: Detection = Detection::On(WarningWindow::DEFAULT);

/// A catalogue: an answer per path (404 for any other), and every request it was sent, head included.
#[derive(Debug, Default)]
struct Catalogue {
    answers: Mutex<HashMap<String, (u16, String)>>,
    seen: Mutex<Vec<String>>,
}

impl Catalogue {
    fn answer(&self, path: &str, status: u16, body: &str) {
        self.answers
            .lock()
            .unwrap()
            .insert(path.to_owned(), (status, body.to_owned()));
    }

    fn product(&self, name: &str, body: &str) {
        self.answer(&format!("/api/v1/products/{name}/"), 200, body);
    }

    fn index(&self, body: &str) {
        self.answer(INDEX, 200, body);
    }

    /// The request lines, `GET /path HTTP/1.1`.
    fn requests(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|head| head.lines().next().unwrap_or_default().to_owned())
            .collect()
    }

    fn asked(&self, path: &str) -> usize {
        let line = format!("GET {path} HTTP/1.1");
        self.requests().iter().filter(|r| **r == line).count()
    }
}

async fn read_head(stream: &mut TcpStream) -> Option<String> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            return Some(String::from_utf8_lossy(&buffer[..end]).into_owned());
        }
    }
}

/// Serves `catalogue` on 127.0.0.1; its address.
async fn serve(catalogue: Arc<Catalogue>) -> SocketAddr {
    let listener = TcpListener::bind((LOOPBACK, 0)).await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let catalogue = Arc::clone(&catalogue);
            tokio::spawn(async move {
                let Some(head) = read_head(&mut stream).await else {
                    return;
                };
                let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
                catalogue.seen.lock().unwrap().push(head);
                let (status, body) = catalogue
                    .answers
                    .lock()
                    .unwrap()
                    .get(&path)
                    .cloned()
                    .unwrap_or((404, r#"{"message":"not found"}"#.to_owned()));
                let reply = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    address
}

/// A guard that resolves the catalogue's name to loopback, and nothing else.
fn guard() -> OutboundGuard {
    let resolver: SharedResolver = Arc::new(ResolveWith(|host: &str| {
        if host == HOST {
            vec![LOOPBACK]
        } else {
            Vec::new()
        }
    }));
    Arc::new(Guard::new(resolver, Vec::new()))
}

fn http() -> OutboundJson {
    OutboundJson::with_timeout(guard(), StdDuration::from_secs(2))
}

/// A lookup at the catalogue's address, loopback allowed — the test's only departure from production.
fn lookup_at(address: SocketAddr) -> EndOfLifeLookup {
    EndOfLifeLookup::at(
        &format!("http://{HOST}:{}/api/v1", address.port()),
        Policy::InternalAllowed,
    )
}

fn artifacts(sbom: &str) -> ScanArtifacts {
    ScanArtifacts::read(format!(r#"{{"sbom":{sbom}}}"#).as_bytes())
        .unwrap_or_else(|e| panic!("{}", e.reason()))
}

/// `EndOfLifeServiceTest.expired`.
fn expired(cycle: &str) -> String {
    format!(
        r#"{{"result": {{"name": "p", "releases": [
           {{"name": "{cycle}", "eolFrom": "2024-06-30", "isEol": true, "isMaintained": false}},
           {{"name": "12", "eolFrom": "2030-06-10", "isEol": false, "isMaintained": true, "latest": {{"name": "12.5"}}}}]}}}}"#
    )
}

const PYTHON_INDEX: &str =
    r#"{"result": [{"identifier": "pkg:generic/python", "product": {"name": "python"}}]}"#;
const DEBIAN_10: &str = r#"{"distro": {"id": "debian", "versionID": "10", "name": "Debian GNU/Linux"}, "artifacts": []}"#;

async fn step(lookup: &EndOfLifeLookup, detection: Detection, sbom: &str) -> Option<Vec<String>> {
    step_at(lookup, detection, sbom, now()).await
}

async fn step_at(
    lookup: &EndOfLifeLookup,
    detection: Detection,
    sbom: &str,
    at: Instant,
) -> Option<Vec<String>> {
    end_of_life_step(detection, lookup, &http(), &artifacts(sbom), at)
        .await
        .map(|found| found.iter().map(|f| f.identifier()).collect())
}

#[tokio::test]
async fn the_base_images_distribution_is_found() {
    let catalogue = Arc::new(Catalogue::default());
    catalogue.product("debian", &expired("10"));
    catalogue.index(r#"{"result":[]}"#);
    let lookup = lookup_at(serve(Arc::clone(&catalogue)).await);

    let found = end_of_life_step(ON, &lookup, &http(), &artifacts(DEBIAN_10), now())
        .await
        .expect("the step ran");
    let [finding] = found.as_slice() else {
        panic!("{found:?}")
    };
    assert_eq!(finding.identifier(), "EOL-debian-10");
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.label, "Debian GNU/Linux");
    assert_eq!(finding.link(), "https://endoflife.date/debian");
    assert_eq!(finding.recommended.as_deref(), Some("12.5"));
    assert_eq!(finding.fix_state(), "fixed");
    // The distribution first, then the index; JSON asked for.
    assert_eq!(
        catalogue.requests(),
        [
            "GET /api/v1/products/debian/ HTTP/1.1",
            "GET /api/v1/identifiers/purl/ HTTP/1.1"
        ]
    );
    let head = catalogue.seen.lock().unwrap()[0].to_ascii_lowercase();
    assert!(head.contains("accept: application/json"), "{head}");
}

#[tokio::test]
async fn a_package_is_found_through_the_index_by_its_cycle() {
    let catalogue = Arc::new(Catalogue::default());
    catalogue.index(PYTHON_INDEX);
    catalogue.product("python", &expired("3.9"));
    let lookup = lookup_at(serve(Arc::clone(&catalogue)).await);

    let found = step(
        &lookup,
        ON,
        r#"{"artifacts": [
            {"name": "python", "version": "3.9.18", "purl": "pkg:generic/python@3.9.18"},
            {"name": "python3", "version": "3.9.2", "purl": "pkg:generic/python@3.9.2"}]}"#,
    )
    .await;
    assert_eq!(found, Some(vec!["EOL-python-3.9".to_owned()]));
}

#[tokio::test]
async fn a_supported_cycle_is_examined_and_finds_nothing() {
    let catalogue = Arc::new(Catalogue::default());
    catalogue.product(
        "debian",
        r#"{"result": {"name": "debian", "releases": [
            {"name": "12", "eolFrom": "2030-06-10", "isEol": false, "isMaintained": true, "latest": {"name": "12.5"}}]}}"#,
    );
    catalogue.index(r#"{"result":[]}"#);
    let lookup = lookup_at(serve(Arc::clone(&catalogue)).await);

    // Present and empty: the step ran and found nothing, which may resolve the backlog.
    assert_eq!(
        step(
            &lookup,
            ON,
            r#"{"distro": {"id": "debian", "versionID": "12", "name": "Debian"}, "artifacts": []}"#
        )
        .await,
        Some(Vec::new())
    );
}

#[tokio::test]
async fn a_catalogue_outage_makes_the_step_absent_not_empty() {
    // Bound and never listening: a connection is refused, and the port stays this test's until `held` is
    // dropped at the end. A listener bound then dropped freed its port, and another test of this file, run
    // beside this one, could take it for its own catalogue — which answered, and the outage read as "found
    // nothing".
    let held = tokio::net::TcpSocket::new_v4().expect("socket");
    held.bind(SocketAddr::new(LOOPBACK, 0)).expect("bind");
    let lookup = lookup_at(held.local_addr().expect("address"));
    assert_eq!(step(&lookup, ON, DEBIAN_10).await, None);
    assert_eq!(step(&lookup, ON, r#"{"artifacts":[]}"#).await, None);
}

#[tokio::test]
async fn one_product_unreachable_makes_the_whole_pass_absent() {
    let catalogue = Arc::new(Catalogue::default());
    catalogue.product("debian", &expired("10"));
    catalogue.index(PYTHON_INDEX);
    catalogue.answer("/api/v1/products/python/", 503, "busy");
    let lookup = lookup_at(serve(Arc::clone(&catalogue)).await);

    let sbom = r#"{"distro": {"id": "debian", "versionID": "10", "name": "Debian"},
                   "artifacts": [{"name": "python", "version": "3.9.18", "purl": "pkg:generic/python@3.9.18"}]}"#;
    assert_eq!(step(&lookup, ON, sbom).await, None);
    assert_eq!(catalogue.asked("/api/v1/products/python/"), 1);
}

#[tokio::test]
async fn an_outage_is_not_cached_the_next_scan_asks_again() {
    let catalogue = Arc::new(Catalogue::default());
    catalogue.answer(INDEX, 503, "busy");
    let lookup = lookup_at(serve(Arc::clone(&catalogue)).await);
    let empty = r#"{"artifacts": []}"#;

    assert_eq!(step(&lookup, ON, empty).await, None);
    catalogue.index(r#"{"result":[]}"#);
    assert_eq!(step(&lookup, ON, empty).await, Some(Vec::new()));
    assert_eq!(catalogue.asked(INDEX), 2);
    // The answer, unlike the outage, is kept for the day.
    assert_eq!(step(&lookup, ON, empty).await, Some(Vec::new()));
    assert_eq!(catalogue.asked(INDEX), 2);
    let tomorrow = now() + Duration::hours(24);
    assert_eq!(
        step_at(&lookup, ON, empty, tomorrow).await,
        Some(Vec::new())
    );
    assert_eq!(catalogue.asked(INDEX), 3, "a day later, asked again");
}

#[tokio::test]
async fn an_unknown_product_is_asked_for_once_not_once_per_package() {
    let catalogue = Arc::new(Catalogue::default());
    catalogue.index(
        r#"{"result": [{"identifier": "pkg:generic/obscure", "product": {"name": "obscure"}}]}"#,
    );
    let lookup = lookup_at(serve(Arc::clone(&catalogue)).await);
    let sbom = r#"{"artifacts": [
        {"name": "obscure", "version": "1.0", "purl": "pkg:generic/obscure@1.0"},
        {"name": "obscure", "version": "1.1", "purl": "pkg:generic/obscure@1.1"}]}"#;

    // A 404 is an answer: the product is unknown, and the step ran.
    assert_eq!(step(&lookup, ON, sbom).await, Some(Vec::new()));
    assert_eq!(step(&lookup, ON, sbom).await, Some(Vec::new()));
    assert_eq!(catalogue.asked("/api/v1/products/obscure/"), 1);
}

#[tokio::test]
async fn detection_switched_off_is_absent_and_asks_nothing() {
    let catalogue = Arc::new(Catalogue::default());
    catalogue.product("debian", &expired("10"));
    catalogue.index(r#"{"result":[]}"#);
    let lookup = lookup_at(serve(Arc::clone(&catalogue)).await);

    assert_eq!(step(&lookup, Detection::Off, DEBIAN_10).await, None);
    assert!(catalogue.requests().is_empty());
}

#[tokio::test]
async fn a_document_that_is_not_a_catalogue_is_absent_and_asks_nothing() {
    let catalogue = Arc::new(Catalogue::default());
    catalogue.index(r#"{"result":[]}"#);
    let lookup = lookup_at(serve(Arc::clone(&catalogue)).await);

    assert_eq!(
        step(&lookup, ON, r#"{"descriptor": {"name": "syft"}}"#).await,
        None
    );
    let no_sbom = ScanArtifacts::read(b"{}").unwrap();
    assert_eq!(
        end_of_life_step(ON, &lookup, &http(), &no_sbom, now()).await,
        None
    );
    assert!(catalogue.requests().is_empty());
}

#[tokio::test]
async fn an_answer_that_is_not_json_is_a_failure() {
    let catalogue = Arc::new(Catalogue::default());
    catalogue.index("<html>maintenance</html>");
    let lookup = lookup_at(serve(Arc::clone(&catalogue)).await);
    assert_eq!(step(&lookup, ON, r#"{"artifacts":[]}"#).await, None);
}

#[tokio::test]
async fn an_index_answered_404_is_an_empty_index() {
    // `OutboundJson.get`: 404 is "nothing here", an answer; the packages then match no product.
    let catalogue = Arc::new(Catalogue::default());
    let lookup = lookup_at(serve(Arc::clone(&catalogue)).await);
    assert_eq!(
        step(
            &lookup,
            ON,
            r#"{"artifacts":[{"name":"python","version":"3.9","purl":"pkg:generic/python@3.9"}]}"#
        )
        .await,
        Some(Vec::new())
    );
    assert_eq!(catalogue.requests(), [format!("GET {INDEX} HTTP/1.1")]);
}

#[tokio::test]
async fn a_version_beyond_an_int_makes_the_pass_absent() {
    // Java's `Integer.parseInt` throws inside the pass, and the step is absent.
    let catalogue = Arc::new(Catalogue::default());
    catalogue.index(PYTHON_INDEX);
    catalogue.product("python", &expired("3.9"));
    let lookup = lookup_at(serve(Arc::clone(&catalogue)).await);
    assert_eq!(
        step(
            &lookup,
            ON,
            r#"{"artifacts":[{"name":"python","version":"3.99999999999","purl":"pkg:generic/python@3"}]}"#
        )
        .await,
        None
    );
}

#[tokio::test]
async fn a_distribution_id_stays_one_path_segment() {
    let catalogue = Arc::new(Catalogue::default());
    catalogue.index(r#"{"result":[]}"#);
    let lookup = lookup_at(serve(Arc::clone(&catalogue)).await);
    let sbom = r#"{"distro": {"id": "../identifiers/purl", "versionID": "1"}, "artifacts": []}"#;
    assert_eq!(step(&lookup, ON, sbom).await, Some(Vec::new()));
    assert_eq!(
        catalogue.requests()[0],
        "GET /api/v1/products/..%2Fidentifiers%2Fpurl/ HTTP/1.1"
    );
}

#[tokio::test]
async fn the_production_policy_refuses_a_catalogue_on_loopback() {
    // The same server, asked under `PublicOnly` as `EndOfLifeLookup::endoflife_date` asks: the guard
    // refuses the loopback address before anything is sent, and the step is absent.
    let catalogue = Arc::new(Catalogue::default());
    catalogue.index(r#"{"result":[]}"#);
    let address = serve(Arc::clone(&catalogue)).await;
    let public = EndOfLifeLookup::at(
        &format!("http://{HOST}:{}/api/v1", address.port()),
        Policy::PublicOnly,
    );
    assert_eq!(step(&public, ON, r#"{"artifacts":[]}"#).await, None);
    assert!(catalogue.requests().is_empty());
    // And the step itself, same server, allowed: it answers.
    assert_eq!(
        step(&lookup_at(address), ON, r#"{"artifacts":[]}"#).await,
        Some(Vec::new())
    );
}

#[tokio::test]
async fn the_json_get_answers_404_as_none_and_refusals_with_the_guards_sentence() {
    let catalogue = Arc::new(Catalogue::default());
    catalogue.answer("/ok", 200, r#"{"a":1}"#);
    catalogue.answer("/busy", 429, "slow down");
    let address = serve(Arc::clone(&catalogue)).await;
    let base = format!("http://{HOST}:{}", address.port());
    let http = http();
    let get = |path: &str, policy| {
        let url = format!("{base}{path}");
        let http = http.clone();
        async move { http.get(&url, policy, "Catalogue").await }
    };
    assert_eq!(
        get("/ok", Policy::InternalAllowed).await,
        Ok(Some(serde_json::json!({"a": 1})))
    );
    assert_eq!(get("/missing", Policy::InternalAllowed).await, Ok(None));
    assert_eq!(
        get("/busy", Policy::InternalAllowed)
            .await
            .unwrap_err()
            .to_string(),
        "Catalogue: HTTP 429, rate-limited."
    );
    let refused = get("/ok", Policy::PublicOnly)
        .await
        .unwrap_err()
        .to_string();
    assert!(refused.starts_with("Catalogue: "), "{refused}");
    assert_eq!(catalogue.asked("/ok"), 1);
}

/// `prepare::prepare` against a real database: the settings it reads, by their stored names.
#[cfg(feature = "db-tests")]
mod with_settings {
    use super::*;
    use vectispire_domain::ingest::{self, Extra};
    use vectispire_domain::issue::FindingType;
    use vectispire_domain::target::ScanTarget;
    use vectispire_kernel::ids::RepositoryId;
    use vectispire_server::clock::Clock;
    use vectispire_server::outbound::Outbound;
    use vectispire_server::prepare::{Prepared, prepare};
    use vectispire_server::state::AppState;
    use vectispire_storage::{fixtures, settings};

    async fn state(name: &str) -> AppState {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_eol_{name}"))
            .await
            .expect("a fresh database");
        let key = vectispire_crypto::EncryptionKey::derive(
            "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
        )
        .expect("key");
        let unrestricted = Outbound::unrestricted();
        AppState::builder(db, Clock::fixed(now()), vec![key])
            .outbound(Outbound {
                guard: guard(),
                git_hosts: unrestricted.git_hosts,
            })
            .build()
            .expect("state")
    }

    fn types(prepared: &Prepared, sbom: &str) -> Vec<FindingType> {
        ingest::observe_with(
            1,
            ScanTarget::Repository(RepositoryId(1)),
            &artifacts(sbom),
            None,
            prepared.extra(),
        )
        .observation
        .scanned_types
        .into_iter()
        .collect()
    }

    #[tokio::test]
    async fn the_defaults_examine_both_and_the_switch_turns_end_of_life_off() {
        let state = state("switch").await;
        let catalogue = Arc::new(Catalogue::default());
        catalogue.product("debian", &expired("10"));
        catalogue.index(r#"{"result":[]}"#);
        let lookup = lookup_at(serve(Arc::clone(&catalogue)).await);
        let sbom = DEBIAN_10;

        // No row: detection on, the window 180 days, no forbidden licence.
        let prepared = prepare(&state, &lookup, &artifacts(sbom)).await.unwrap();
        assert_eq!(
            prepared
                .end_of_life
                .as_ref()
                .map(|f| f.iter().map(|f| f.identifier()).collect::<Vec<_>>()),
            Some(vec!["EOL-debian-10".to_owned()])
        );
        assert!(prepared.licenses.is_empty());
        assert_eq!(
            types(&prepared, sbom),
            [FindingType::License, FindingType::Eol]
        );

        settings::put(&state.db, "eol_detection_enabled", "false")
            .await
            .unwrap();
        let prepared = prepare(&state, &lookup, &artifacts(sbom)).await.unwrap();
        assert_eq!(prepared.end_of_life, None);
        assert_eq!(types(&prepared, sbom), [FindingType::License]);
    }

    #[tokio::test]
    async fn the_window_and_the_licence_list_are_read_from_their_settings() {
        let state = state("window").await;
        let catalogue = Arc::new(Catalogue::default());
        // Ends in 100 days from `now()`: inside 180, outside 30.
        catalogue.product(
            "debian",
            r#"{"result":{"releases":[{"name":"12","eolFrom":"2026-11-26","isEol":false,"isMaintained":true}]}}"#,
        );
        catalogue.index(r#"{"result":[]}"#);
        let lookup = lookup_at(serve(Arc::clone(&catalogue)).await);
        let sbom = r#"{"distro":{"id":"debian","versionID":"12"},
                       "artifacts":[{"name":"x","version":"1","licenses":["GPL-3.0-only"]}]}"#;

        let prepared = prepare(&state, &lookup, &artifacts(sbom)).await.unwrap();
        assert_eq!(prepared.end_of_life.as_ref().map(Vec::len), Some(1));

        settings::put(&state.db, "eol_warn_days", "30")
            .await
            .unwrap();
        settings::put(&state.db, "license_blocklist", "gpl-3.0-only")
            .await
            .unwrap();
        let prepared = prepare(&state, &lookup, &artifacts(sbom)).await.unwrap();
        assert_eq!(prepared.end_of_life, Some(Vec::new()));
        let observed = ingest::observe_with(
            1,
            ScanTarget::Repository(RepositoryId(1)),
            &artifacts(sbom),
            None,
            prepared.extra(),
        );
        assert_eq!(observed.rows[0].identifier.as_deref(), Some("GPL-3.0-only"));
        assert_eq!(observed.rows[0].kind, FindingType::License);
    }

    #[tokio::test]
    async fn no_catalogue_reads_nothing_and_examines_nothing() {
        let state = state("nothing").await;
        let lookup = EndOfLifeLookup::at("http://endoflife.invalid:1/api/v1", Policy::PublicOnly);
        let prepared = prepare(&state, &lookup, &artifacts(r#"{"artifacts":"x"}"#))
            .await
            .unwrap();
        assert_eq!(prepared, Prepared::default());
        assert!(
            ingest::observe_with(
                1,
                ScanTarget::Repository(RepositoryId(1)),
                &artifacts(r#"{"artifacts":"x"}"#),
                None,
                Extra::default()
            )
            .observation
            .scanned_types
            .is_empty()
        );
    }
}
