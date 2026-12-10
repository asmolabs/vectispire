//! The four imports of the CI/CD API against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or
//! PostgreSQL) — Java's `SarifImportRoutesTest`, `ReportImportRoutesTest`, `BuildSbomImportRoutesTest`
//! and the imports' part of `RequestBodyLimitRoutesTest` and `ListPagingEstateRoutesTest`, carried.
//! The sources are declared by a fixture: their administration is a screen's, not ported here.
//! Fails without the URL: a suite that skips itself reports green having checked nothing.

#![allow(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::instant::{Duration, Instant};
use vectispire_domain::role::Role;
use vectispire_domain::scan_artifacts::{Sbom, ScanArtifacts};
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, HistoryScan, OwnedKey, SourceFixture};
use vectispire_storage::{Database, imports, users};

const PASSWORD: &str = "a long enough passphrase";
const MIB: usize = 1024 * 1024;

const LEDGER_BOM: &[u8] =
    include_bytes!("../../../test-fixtures/build-sbom/cyclonedx-maven-ledger.json");
const LEDGER_SYFT: &str = include_str!("../../../test-fixtures/build-sbom/syft-ledger.json");

const JACOCO: &str = concat!(
    r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
    r#"<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd"><report name="app">"#,
    r#"<package name="a"><counter type="LINE" missed="9" covered="1"/></package>"#,
    r#"<counter type="LINE" missed="20" covered="80"/><counter type="BRANCH" missed="5" covered="15"/>"#,
    "</report>"
);

const JUNIT: &str = concat!(
    r#"<?xml version="1.0" encoding="UTF-8"?><testsuite name="com.example.AppTest">"#,
    r#"<testcase name="a"/><testcase name="b"><failure message="no"/></testcase>"#,
    r#"<testcase name="c"><skipped/></testcase></testsuite>"#
);

fn now() -> Instant {
    Instant::utc(2026, 6, 1, 12, 0, 0).expect("instant")
}

fn hours_ago(hours: i64) -> Instant {
    now() - Duration::hours(hours)
}

/// How a request presents itself.
#[derive(Debug, Clone, Copy)]
enum As<'a> {
    Nobody,
    Bearer(&'a str),
}

struct Key {
    id: String,
    secret: String,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Reply {
    fn detail(&self) -> &str {
        self.body["detail"].as_str().unwrap_or("")
    }
}

struct App {
    router: Router,
    db: Database,
    owner: i64,
    project: i64,
    in_scope: i64,
    also_in_scope: i64,
    out_of_scope: i64,
}

impl App {
    /// An estate: a project holding two repositories, a third filed nowhere, and the account the
    /// pipeline keys act for — an administrator, who may cause effects.
    async fn new(name: &str) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_imports_{name}"))
            .await
            .expect("a fresh database");
        let state = AppState::configured(
            db.clone(),
            Clock::fixed(now()),
            Vec::new(),
            Default::default(),
            vectispire_server::outbound::Outbound::unrestricted(),
        )
        .expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        let owner = users::insert(
            &db,
            "pipeline-owner",
            None,
            Role::Admin,
            &hash,
            false,
            now(),
        )
        .await
        .expect("owner");
        let project = fixtures::project(&db, "payments", now())
            .await
            .expect("project");
        let mut repositories = Vec::new();
        for (index, filed) in [true, true, false].into_iter().enumerate() {
            let id =
                fixtures::repository(&db, &format!("https://example.invalid/r{index}.git"), "")
                    .await
                    .expect("repository");
            if filed {
                fixtures::file_in_project(&db, true, id, project)
                    .await
                    .expect("filed");
            }
            repositories.push(id);
        }
        Self {
            router,
            db,
            owner,
            project,
            in_scope: repositories[0],
            also_in_scope: repositories[1],
            out_of_scope: repositories[2],
        }
    }

    async fn account(&self, name: &str, role: Role) -> String {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account");
        let reply = self
            .send(
                Method::POST,
                "/api/v1/auth/login",
                As::Nobody,
                Some("application/json"),
                json!({"username": name, "password": PASSWORD})
                    .to_string()
                    .into_bytes(),
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        reply.body["token"].as_str().expect("token").to_owned()
    }

    /// An integration key for the owner, with `scopes`, restricted to a repository when given.
    async fn key(&self, name: &str, scopes: &str, repository: Option<i64>) -> Key {
        let secret = format!("zsk_{name:x<43}");
        let hash = vectispire_crypto::hash_password_with(&secret, 64, 1, 1).expect("hash");
        let id = uuid::Uuid::new_v4().to_string();
        fixtures::owned_key(
            &self.db,
            &OwnedKey {
                id: &id,
                name,
                prefix: &secret[..12],
                hash: &hash,
                scopes,
                owner: Some(self.owner),
                target: repository.map(|r| ("repository", r)),
                expires_at: None,
            },
            now(),
        )
        .await
        .expect("key");
        Key { id, secret }
    }

    /// A source declared on the project for `key`.
    async fn declare(&self, slug: &str, key: &Key, kinds: &str, tools: &str) -> i64 {
        fixtures::sarif_source(
            &self.db,
            &SourceFixture {
                slug,
                api_key_id: &key.id,
                project: Some(self.project),
                repository: None,
                tools,
                kinds,
                enabled: true,
            },
            now(),
        )
        .await
        .expect("source")
    }

    /// A key holding `scopes`, declared for `kinds` on the project.
    async fn declared(&self, slug: &str, scopes: &str, kinds: &str) -> Key {
        let key = self.key(slug, scopes, None).await;
        self.declare(slug, &key, kinds, "semgrep oss,sonarqube")
            .await;
        key
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        who: As<'_>,
        content_type: Option<&str>,
        body: Vec<u8>,
        declared_length: Option<usize>,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::USER_AGENT, "imports-test");
        if let As::Bearer(token) = who {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(kind) = content_type {
            request = request.header(header::CONTENT_TYPE, kind);
        }
        if let Some(length) = declared_length {
            request = request.header(header::CONTENT_LENGTH, length);
        }
        let response = self
            .router
            .clone()
            .oneshot(request.body(Body::from(body)).expect("request"))
            .await
            .expect("response");
        let (status, headers) = (response.status(), response.headers().clone());
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Reply {
            status,
            headers,
            body,
        }
    }

    async fn upload(
        &self,
        route: &str,
        repository: i64,
        query: &str,
        who: As<'_>,
        content_type: &str,
        document: &[u8],
    ) -> Reply {
        self.send(
            Method::POST,
            &format!("/api/v1/repositories/{repository}/{route}{query}"),
            who,
            Some(content_type),
            document.to_vec(),
            None,
        )
        .await
    }

    async fn sarif(&self, who: As<'_>, repository: i64, document: &str) -> Reply {
        self.upload(
            "sarif-imports",
            repository,
            "",
            who,
            "application/sarif+json",
            document.as_bytes(),
        )
        .await
    }

    async fn coverage(&self, who: As<'_>, repository: i64, query: &str, document: &[u8]) -> Reply {
        self.upload(
            "coverage-imports",
            repository,
            query,
            who,
            "application/xml",
            document,
        )
        .await
    }

    async fn tests(&self, who: As<'_>, repository: i64, kind: &str, document: &[u8]) -> Reply {
        self.upload("test-report-imports", repository, "", who, kind, document)
            .await
    }

    async fn sbom(&self, who: As<'_>, repository: i64, document: &[u8]) -> Reply {
        self.upload(
            "build-sbom-imports",
            repository,
            "?commit=4f2a9c1&branch=main",
            who,
            "application/vnd.cyclonedx+json",
            document,
        )
        .await
    }

    async fn get(&self, path: &str, who: As<'_>) -> Reply {
        self.send(Method::GET, path, who, None, Vec::new(), None)
            .await
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("count")
    }

    async fn audited(&self, operation: &str) -> Vec<String> {
        fixtures::texts(
            &self.db,
            &format!(
                "select description from t_audit_log where operation_type = '{operation}' order by `timestamp`, id"
            ),
        )
        .await
        .expect("audit")
    }

    /// The repository's open imported issues: `(identifier, tool, import source, tool name, tool
    /// version, file, first scan, times seen)`.
    async fn open_imported(&self, repository: i64) -> Vec<BTreeMap<&'static str, String>> {
        let columns = [
            "identifier",
            "tool",
            "import_source",
            "tool_name",
            "tool_version",
            "file_path",
        ];
        let mut rows = Vec::new();
        let ids = fixtures::texts(
            &self.db,
            &format!(
                "select concat('', id) from t_issue where repo_id = {repository} and type = 'imported' and state = 'open' order by id"
            ),
        )
        .await
        .expect("ids");
        for id in ids {
            let mut row = BTreeMap::new();
            for column in columns {
                let value = fixtures::texts(
                    &self.db,
                    &format!("select coalesce({column}, '-') from t_issue where id = {id}"),
                )
                .await
                .expect("column");
                row.insert(column, value.into_iter().next().unwrap_or_default());
            }
            row.insert(
                "first_seen_scan_id",
                fixtures::texts(
                    &self.db,
                    &format!(
                        "select case when first_seen_scan_id is null then 'none' else 'some' end from t_issue where id = {id}"
                    ),
                )
                .await
                .expect("scan")
                .concat(),
            );
            row.insert(
                "times_seen",
                fixtures::texts(
                    &self.db,
                    &format!("select concat('', times_seen) from t_issue where id = {id}"),
                )
                .await
                .expect("times seen")
                .concat(),
            );
            rows.push(row);
        }
        rows
    }

    /// A completed scan of `branch`, its SBOM Syft's, its inventory written as a result writes it.
    async fn scan(&self, repository: i64, branch: &str, created_at: Instant) -> i64 {
        let id = fixtures::history_scan(
            &self.db,
            &HistoryScan {
                repository: Some(repository),
                container: None,
                status: "completed",
                created_at,
                sbom: Some(LEDGER_SYFT),
                examined_types: Some("vulnerability"),
                plugin_steps: None,
                version: None,
                detected_languages: None,
            },
        )
        .await
        .expect("scan");
        fixtures::execute(
            &self.db,
            &format!("update t_scan set branch = '{branch}' where id = {id}"),
        )
        .await
        .expect("branch");
        fixtures::scanned_inventory(&self.db, id, &syft())
            .await
            .expect("inventory");
        id
    }

    /// A scan's inventory: name → `version origin`.
    async fn inventory(&self, scan: i64) -> BTreeMap<String, String> {
        fixtures::components(&self.db, scan)
            .await
            .expect("components")
            .into_iter()
            .map(|row| {
                (
                    row.name,
                    format!(
                        "{} {}",
                        row.version.unwrap_or_default(),
                        row.origin.unwrap_or_else(|| "scanner".to_owned())
                    ),
                )
            })
            .collect()
    }
}

fn syft() -> Sbom {
    ScanArtifacts::read(format!(r#"{{"sbom": {LEDGER_SYFT}}}"#).as_bytes())
        .expect("readable")
        .sbom
        .expect("an SBOM")
}

/// A one-run SARIF log whose results are `(rule, path)` pairs.
fn sarif(tool: &str, version: &str, results: &[(&str, &str)]) -> String {
    let results: Vec<String> = results
        .iter()
        .map(|(rule, path)| {
            format!(
                r#"{{"ruleId":"{rule}","level":"error","message":{{"text":"found"}},"locations":[{{"physicalLocation":{{"artifactLocation":{{"uri":"{path}","uriBaseId":"%SRCROOT%"}},"region":{{"startLine":7}}}}}}]}}"#
            )
        })
        .collect();
    format!(
        r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"{tool}","semanticVersion":"{version}"}}}},"results":[{}]}}]}}"#,
        results.join(",")
    )
}

fn entries(map: &[(&str, &str)]) -> BTreeMap<String, String> {
    map.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("an array")
        .iter()
        .map(|v| v.as_str().expect("a string").to_owned())
        .collect()
}

/// A zip of `entries`, deflated, as `ZipOutputStream` writes them (a signed data descriptor after each).
fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, content) in entries {
        let stream = miniz_like_deflate(content);
        out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        out.extend_from_slice(&[20, 0, 8, 0, 8, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&[0; 12]);
        out.extend_from_slice(&u16::try_from(name.len()).expect("name").to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&stream.bytes);
        out.extend_from_slice(&0x0807_4b50_u32.to_le_bytes());
        out.extend_from_slice(&stream.crc.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(stream.bytes.len())
                .expect("size")
                .to_le_bytes(),
        );
        out.extend_from_slice(&stream.size.to_le_bytes());
    }
    out.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
    out
}

struct Deflated {
    bytes: Vec<u8>,
    size: u32,
    crc: u32,
}

/// A raw DEFLATE stream of `content` as one fixed-Huffman block, runs of one repeated byte written as
/// back-references (258 bytes in 13 bits): a 40 MiB bomb costs a few hundred kilobytes to make and
/// nothing to compute. Every byte must be below 144.
fn miniz_like_deflate(content: &[u8]) -> Deflated {
    struct Bits {
        out: Vec<u8>,
        current: u64,
        count: u32,
    }
    impl Bits {
        fn put(&mut self, value: u64, width: u32) {
            self.current |= value << self.count;
            self.count += width;
            while self.count >= 8 {
                self.out.push((self.current & 0xff) as u8);
                self.current >>= 8;
                self.count -= 8;
            }
        }
        fn code(&mut self, code: u64, width: u32) {
            let reversed = (0..width).fold(0, |r, i| r | (((code >> i) & 1) << (width - 1 - i)));
            self.put(reversed, width);
        }
    }
    let mut bits = Bits {
        out: Vec::new(),
        current: 0,
        count: 0,
    };
    bits.put(1, 1);
    bits.put(1, 2);
    let mut index = 0;
    while index < content.len() {
        let byte = content[index];
        assert!(byte < 144, "a literal of eight bits");
        bits.code(0x30 + u64::from(byte), 8);
        index += 1;
        while index + 258 <= content.len() && content[index..index + 258].iter().all(|b| *b == byte)
        {
            bits.code(0b1100_0101, 8);
            bits.code(0, 5);
            index += 258;
        }
    }
    bits.code(0, 7);
    if bits.count > 0 {
        bits.put(0, 8 - bits.count);
    }
    Deflated {
        bytes: bits.out,
        size: u32::try_from(content.len()).expect("size"),
        crc: crc32(content),
    }
}

fn crc32(content: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for byte in content {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

// ============================================================================================ SARIF

/// Java's `ReportedRepositories.announce`: an accepted SARIF, coverage or test report queues the
/// checklists' answer for its repository, in the import's transaction — never the OWASP report, which
/// only a scan asks for — and nothing while the checklists' switch is off.
#[tokio::test]
async fn an_accepted_report_queues_the_checklists_answer_for_its_repository() {
    let app = App::new("reactions").await;
    fixtures::execute(&app.db, "insert into t_setting (`key`, value) values ('ai_review_owasp_after_scan', 'true'), ('ai_review_enabled', 'true')").await.expect("switches");
    let queued = || async {
        fixtures::pairs(
            &app.db,
            "select message_type, payload from t_outbox_message where message_type in ('checklist_answer', 'owasp_report_after_scan')",
        )
        .await
        .expect("outbox")
    };
    let sarif_key = app.declared("team-ci", "sarif_import", "sarif").await;
    let report_key = app
        .declared("ledger-ci", "report_import", "coverage,test_report")
        .await;
    let document = sarif("Semgrep OSS", "1.90.0", &[("python.eval", "src/app.py")]);
    let imported = [
        app.sarif(As::Bearer(&sarif_key.secret), app.in_scope, &document)
            .await,
        app.coverage(
            As::Bearer(&report_key.secret),
            app.in_scope,
            "?format=jacoco",
            JACOCO.as_bytes(),
        )
        .await,
        app.tests(
            As::Bearer(&report_key.secret),
            app.also_in_scope,
            "application/xml",
            JUNIT.as_bytes(),
        )
        .await,
    ];
    for reply in &imported {
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    }
    let rows = queued().await;
    assert_eq!(rows.len(), 3, "{rows:?}");
    let mut repositories: Vec<i64> = rows
        .iter()
        .map(|(kind, payload)| {
            assert_eq!(kind, "checklist_answer");
            let payload: Value = serde_json::from_str(payload).expect("json");
            assert!(payload["message_id"].is_string());
            payload["repository_id"].as_i64().expect("a repository")
        })
        .collect();
    repositories.sort_unstable();
    let mut expected = vec![app.in_scope, app.in_scope, app.also_in_scope];
    expected.sort_unstable();
    assert_eq!(repositories, expected);

    fixtures::execute(
        &app.db,
        "insert into t_setting (`key`, value) values ('checklist_auto_answer', 'false')",
    )
    .await
    .expect("switch");
    let again = app
        .tests(
            As::Bearer(&report_key.secret),
            app.in_scope,
            "application/xml",
            JUNIT.as_bytes(),
        )
        .await;
    assert_eq!(again.status, StatusCode::CREATED, "{}", again.body);
    assert_eq!(
        queued().await.len(),
        3,
        "nothing more is queued while the switch is off"
    );
}

#[tokio::test]
async fn sarif_tools_are_a_list_one_per_run_and_a_comma_in_a_version_does_not_split_one() {
    let app = App::new("sarif_tools").await;
    let key = app.declared("team-ci", "sarif_import", "sarif").await;
    let semgrep = sarif(
        "Semgrep OSS",
        "1.90.0, build 7",
        &[("python.eval", "src/app.py")],
    );
    let sonar = sarif("SonarQube", "10.4", &[("java:S2076", "src/Main.java")]);
    let two_runs = format!(
        "{},{}",
        &semgrep[..semgrep.rfind(']').expect("runs")],
        &sonar[sonar.find("\"runs\":[").expect("runs") + 8..]
    );

    let reply = app
        .sarif(As::Bearer(&key.secret), app.in_scope, &two_runs)
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    assert_eq!(
        strings(&reply.body["tools"]),
        ["Semgrep OSS 1.90.0; build 7", "SonarQube 10.4"]
    );
    assert_eq!(
        strings(&reply.body["toolKeys"]),
        ["import:team-ci/semgrep oss", "import:team-ci/sonarqube"]
    );
    let admin = app.account("admin", Role::Admin).await;
    let history = app
        .get(
            &format!("/api/v1/repositories/{}/sarif-imports", app.in_scope),
            As::Bearer(&admin),
        )
        .await;
    assert_eq!(history.status, StatusCode::OK);
    assert_eq!(
        history.body[0], reply.body,
        "the history answers what the import answered"
    );
}

#[tokio::test]
async fn sarif_an_import_from_before_tool_keys_reads_null_keys() {
    let app = App::new("sarif_null_keys").await;
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_sarif_import (source_id, source_slug, repo_id, tools, document_sha256, results_count,
                                         created_count, resolved_count, reopened_count, imported_at, imported_by, api_key_id)
             values (1, 'team-ci', {}, 'Semgrep OSS 1.89.0', '{}', 0, 0, 0, 0, '2026-05-01 10:00:00', 'pipeline',
                     '00000000-0000-0000-0000-000000000001')",
            app.in_scope,
            "a".repeat(64)
        ),
    )
    .await
    .expect("an old import");
    let admin = app.account("admin", Role::Admin).await;
    let history = app
        .get(
            &format!("/api/v1/repositories/{}/sarif-imports", app.in_scope),
            As::Bearer(&admin),
        )
        .await;
    assert_eq!(strings(&history.body[0]["tools"]), ["Semgrep OSS 1.89.0"]);
    assert!(history.body[0]["toolKeys"].is_null());
    let fields: Vec<&str> = history.body[0]
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        fields,
        [
            "id",
            "sourceId",
            "sourceSlug",
            "repoId",
            "tools",
            "toolKeys",
            "documentSha256",
            "resultsCount",
            "createdCount",
            "resolvedCount",
            "reopenedCount",
            "importedAt",
            "importedBy",
            "apiKeyId"
        ]
    );
}

#[tokio::test]
async fn sarif_a_declared_sources_report_opens_imported_issues_that_say_where_they_came_from() {
    let app = App::new("sarif_provenance").await;
    let key = app.declared("team-ci", "sarif_import", "sarif").await;
    let reply = app
        .sarif(
            As::Bearer(&key.secret),
            app.in_scope,
            &sarif(
                "Semgrep OSS",
                "1.90.0",
                &[
                    ("python.eval", "src/app.py"),
                    ("python.exec", "./src/run.py"),
                ],
            ),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    assert_eq!(reply.body["sourceSlug"], "team-ci");
    assert_eq!(reply.body["repoId"], app.in_scope);
    assert_eq!(reply.body["resultsCount"], 2);
    assert_eq!(reply.body["createdCount"], 2);
    assert_eq!(strings(&reply.body["tools"]), ["Semgrep OSS 1.90.0"]);
    assert_eq!(
        strings(&reply.body["toolKeys"]),
        ["import:team-ci/semgrep oss"]
    );
    assert_eq!(reply.body["apiKeyId"], key.id);
    assert_eq!(reply.body["importedBy"], "pipeline-owner (API key team-ci)");
    assert_eq!(reply.body["importedAt"], "2026-06-01T12:00:00Z");
    let sha = reply.body["documentSha256"].as_str().expect("sha");
    assert!(sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()));

    let open = app.open_imported(app.in_scope).await;
    assert_eq!(open.len(), 2);
    for issue in &open {
        assert_eq!(issue["tool"], "import:team-ci/semgrep oss");
        assert_eq!(issue["import_source"], "team-ci");
        assert_eq!(issue["tool_name"], "Semgrep OSS");
        assert_eq!(issue["tool_version"], "1.90.0");
        assert_eq!(
            issue["first_seen_scan_id"], "none",
            "no scan: the import record is its evidence"
        );
    }
    let mut files: Vec<&str> = open.iter().map(|i| i["file_path"].as_str()).collect();
    files.sort_unstable();
    assert_eq!(files, ["src/app.py", "src/run.py"]);
    let audited = app.audited("SARIF_IMPORTED").await;
    assert_eq!(
        audited,
        [format!(
            "SARIF from source \"team-ci\" (Semgrep OSS 1.90.0) imported into repository {}: 2 result(s), 2 new, 0 resolved, sha256 {}.",
            app.in_scope,
            &sha[..12]
        )]
    );

    let admin = app.account("admin", Role::Admin).await;
    let history = app
        .get(
            &format!("/api/v1/repositories/{}/sarif-imports", app.in_scope),
            As::Bearer(&admin),
        )
        .await;
    assert_eq!(history.body[0]["sourceSlug"], "team-ci");
    let absent = app
        .get(
            "/api/v1/repositories/999999/sarif-imports",
            As::Bearer(&admin),
        )
        .await;
    assert_eq!(absent.status, StatusCode::NOT_FOUND);
    assert_eq!(absent.detail(), "No repository 999999.");
}

#[tokio::test]
async fn sarif_a_later_report_resolves_what_its_tool_no_longer_reports_that_tools_only() {
    let app = App::new("sarif_resolve").await;
    let key = app.declared("team-ci", "sarif_import", "sarif").await;
    let who = As::Bearer(&key.secret);
    app.sarif(
        who,
        app.in_scope,
        &sarif(
            "Semgrep OSS",
            "1.90.0",
            &[("python.eval", "src/app.py"), ("python.exec", "src/run.py")],
        ),
    )
    .await;
    app.sarif(
        who,
        app.in_scope,
        &sarif("SonarQube", "10.6", &[("S2076", "src/app.py")]),
    )
    .await;

    // Semgrep again, a version later, one finding fixed: the other keeps its identity.
    let again = app
        .sarif(
            who,
            app.in_scope,
            &sarif("semgrep oss", "1.91.0", &[("python.eval", "src/app.py")]),
        )
        .await;
    assert_eq!(again.status, StatusCode::CREATED);
    assert_eq!(again.body["resolvedCount"], 1);
    assert_eq!(again.body["createdCount"], 0);
    let open = app.open_imported(app.in_scope).await;
    let mut identifiers: Vec<&str> = open.iter().map(|i| i["identifier"].as_str()).collect();
    identifiers.sort_unstable();
    assert_eq!(identifiers, ["S2076", "python.eval"]);
    let eval = open
        .iter()
        .find(|i| i["identifier"] == "python.eval")
        .expect("python.eval");
    assert_eq!(eval["times_seen"], "2");
    assert_eq!(eval["tool_version"], "1.91.0");
}

/// The declared-source refusal: a key with the scope, on a repository it sees, with a document that
/// reads — refused for one reason only, that no source is declared for it.
#[tokio::test]
async fn sarif_a_key_no_source_is_declared_for_is_refused_and_audited() {
    let app = App::new("sarif_undeclared").await;
    // Another key's source, declared for everything this request asks: only the key's own lookup
    // tells them apart.
    app.declared("team-ci", "sarif_import", "sarif").await;
    let stranger = app.key("stranger", "sarif_import", None).await;
    let reply = app
        .sarif(
            As::Bearer(&stranger.secret),
            app.in_scope,
            &sarif("Semgrep OSS", "1", &[("r", "a.py")]),
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.body["code"], "import-refused");
    assert_eq!(
        reply.detail(),
        "This key is not declared as an enabled SARIF source."
    );
    assert_eq!(
        app.audited("SARIF_IMPORT_REFUSED").await,
        ["SARIF import refused: the key \"stranger\" is not declared as an enabled SARIF source."]
    );
    assert!(app.open_imported(app.in_scope).await.is_empty());
}

#[tokio::test]
async fn sarif_a_session_is_not_a_source_and_a_key_without_the_scope_never_reaches_the_route() {
    let app = App::new("sarif_session").await;
    let admin = app.account("admin", Role::Admin).await;
    let session = app
        .sarif(
            As::Bearer(&admin),
            app.in_scope,
            &sarif("Semgrep OSS", "1", &[("r", "a.py")]),
        )
        .await;
    assert_eq!(session.status, StatusCode::FORBIDDEN);
    assert_eq!(session.body["code"], "import-refused");
    assert!(session.detail().contains("session"), "{}", session.body);
    let reader = app.key("reader", "read", None).await;
    let refused = app
        .sarif(
            As::Bearer(&reader.secret),
            app.in_scope,
            &sarif("Semgrep OSS", "1", &[("r", "a.py")]),
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.body["code"], "credential-not-accepted");
    assert_eq!(
        refused.detail(),
        "This API key lacks the sarif_import scope."
    );
    assert!(
        app.audited("SARIF_IMPORT_REFUSED").await.is_empty(),
        "a session is not audited as a source"
    );
}

#[tokio::test]
async fn sarif_a_repository_outside_the_scope_answers_as_absent_and_a_restricted_key_stays_narrow()
{
    let app = App::new("sarif_scope").await;
    let key = app.declared("team-ci", "sarif_import", "sarif").await;
    let document = sarif("Semgrep OSS", "1", &[("r", "a.py")]);
    let outside = app
        .sarif(As::Bearer(&key.secret), app.out_of_scope, &document)
        .await;
    assert_eq!(outside.status, StatusCode::NOT_FOUND);
    assert_eq!(
        outside.detail(),
        format!("No repository {}.", app.out_of_scope)
    );
    let absent = app.sarif(As::Bearer(&key.secret), 999_999, &document).await;
    assert_eq!(absent.status, StatusCode::NOT_FOUND);
    assert!(app.open_imported(app.out_of_scope).await.is_empty());
    assert_eq!(
        app.audited("SARIF_IMPORT_REFUSED").await,
        [format!(
            "SARIF import refused: source \"team-ci\" is not declared for repository {}.",
            app.out_of_scope
        )],
        "out of scope is a claim, audited; a repository that does not exist is not"
    );

    let restricted = app
        .key("one-repo", "sarif_import", Some(app.in_scope))
        .await;
    app.declare("one-repo", &restricted, "sarif", "semgrep oss")
        .await;
    let hidden = app
        .sarif(As::Bearer(&restricted.secret), app.also_in_scope, &document)
        .await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    let own = app
        .sarif(As::Bearer(&restricted.secret), app.in_scope, &document)
        .await;
    assert_eq!(own.status, StatusCode::CREATED, "{}", own.body);
}

#[tokio::test]
async fn sarif_a_tool_the_source_is_not_declared_for_is_refused() {
    let app = App::new("sarif_tool").await;
    let key = app.declared("team-ci", "sarif_import", "sarif").await;
    let reply = app
        .sarif(
            As::Bearer(&key.secret),
            app.in_scope,
            &sarif("SonarCloud", "1", &[("S1", "a.py")]),
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(
        reply.detail(),
        "Source \"team-ci\" is declared for [semgrep oss, sonarqube]; this report was produced by \"SonarCloud\"."
    );
    assert_eq!(
        app.audited("SARIF_IMPORT_REFUSED").await,
        [
            "SARIF import refused: source \"team-ci\" delivered a report from undeclared tool \"SonarCloud\"."
        ]
    );
    assert!(app.open_imported(app.in_scope).await.is_empty());
}

#[tokio::test]
async fn sarif_a_link_an_absolute_path_a_failed_run_or_no_results_is_refused_and_writes_nothing() {
    let app = App::new("sarif_documents").await;
    let key = app.declared("team-ci", "sarif_import", "sarif").await;
    let who = As::Bearer(&key.secret);
    let link = app
        .sarif(
            who,
            app.in_scope,
            &sarif("Semgrep OSS", "1", &[("r", "https://evil.example/a.py")]),
        )
        .await;
    assert_eq!(link.status, StatusCode::BAD_REQUEST);
    assert_eq!(link.body["code"], "invalid-request");
    assert!(
        link.detail().contains("outside the analysed tree"),
        "{}",
        link.body
    );
    let absolute = app
        .sarif(
            who,
            app.in_scope,
            &sarif("Semgrep OSS", "1", &[("r", "/builds/team/app/a.py")]),
        )
        .await;
    assert_eq!(absolute.status, StatusCode::BAD_REQUEST);
    let failed = app
        .sarif(who, app.in_scope, r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep OSS"}},"invocations":[{"executionSuccessful":false}],"results":[]}]}"#)
        .await;
    assert_eq!(failed.status, StatusCode::BAD_REQUEST);
    assert!(failed.detail().contains("did not execute"));
    let computed_none = app
        .sarif(
            who,
            app.in_scope,
            r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Semgrep OSS"}}}]}"#,
        )
        .await;
    assert!(computed_none.detail().contains("no results"));
    let no_run = app
        .sarif(who, app.in_scope, r#"{"version":"2.1.0","runs":[]}"#)
        .await;
    assert_eq!(no_run.status, StatusCode::BAD_REQUEST);
    let not_json = app.sarif(who, app.in_scope, "not json").await;
    assert_eq!(not_json.status, StatusCode::BAD_REQUEST);
    assert!(
        not_json
            .detail()
            .starts_with("The SARIF document is not readable JSON: ")
    );
    assert!(app.open_imported(app.in_scope).await.is_empty());
    assert_eq!(app.count("select count(*) from t_sarif_import").await, 0);
}

#[tokio::test]
async fn sarif_a_disabled_or_removed_sources_key_imports_nothing() {
    let app = App::new("sarif_disabled").await;
    let key = app.declared("team-ci", "sarif_import", "sarif").await;
    let document = sarif("Semgrep OSS", "1", &[("r", "a.py")]);
    fixtures::execute(&app.db, "update t_sarif_source set enabled = false")
        .await
        .expect("disabled");
    let disabled = app
        .sarif(As::Bearer(&key.secret), app.in_scope, &document)
        .await;
    assert_eq!(disabled.status, StatusCode::FORBIDDEN);
    fixtures::execute(&app.db, "delete from t_sarif_source")
        .await
        .expect("removed");
    let removed = app
        .sarif(As::Bearer(&key.secret), app.in_scope, &document)
        .await;
    assert_eq!(removed.status, StatusCode::FORBIDDEN);
    assert_eq!(app.count("select count(*) from t_sarif_import").await, 0);
}

#[tokio::test]
async fn sarif_a_source_declared_for_coverage_alone_deposits_no_finding_whatever_its_keys_scopes() {
    let app = App::new("sarif_kind").await;
    let key = app
        .declared("coverage-only", "sarif_import,report_import", "coverage")
        .await;
    let reply = app
        .sarif(
            As::Bearer(&key.secret),
            app.in_scope,
            &sarif("Semgrep OSS", "1", &[("r", "a.py")]),
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(
        reply.detail(),
        "Source \"coverage-only\" is not declared to deliver SARIF."
    );
    assert_eq!(app.audited("SARIF_IMPORT_REFUSED").await.len(), 1);
}

#[tokio::test]
async fn sarif_a_media_type_the_route_does_not_read_is_spring_s_415() {
    let app = App::new("sarif_media").await;
    let key = app.declared("team-ci", "sarif_import", "sarif").await;
    let reply = app
        .upload(
            "sarif-imports",
            app.in_scope,
            "",
            As::Bearer(&key.secret),
            "text/plain; charset=UTF-8",
            b"{}",
        )
        .await;
    assert_eq!(reply.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(reply.body["code"], "unsupported-media-type");
    assert_eq!(
        reply.detail(),
        "Content-Type 'text/plain;charset=UTF-8' is not supported."
    );
    assert_eq!(
        reply.headers[header::ACCEPT],
        "application/json, application/sarif+json"
    );
    let json = app
        .upload(
            "sarif-imports",
            app.in_scope,
            "",
            As::Bearer(&key.secret),
            "application/json; charset=utf-8",
            sarif("Semgrep OSS", "1", &[("r", "a.py")]).as_bytes(),
        )
        .await;
    assert_eq!(json.status, StatusCode::CREATED, "{}", json.body);
}

// ======================================================================================= body limits

/// A declared length past the route's ceiling is refused before the credential is read; a route with a
/// ceiling of its own keeps it — the default's 1 MiB does not clamp it — and reaches the refusal of
/// the missing key.
#[tokio::test]
async fn the_ceilings_are_the_routes_own_and_refused_before_the_credential() {
    let app = App::new("ceilings").await;
    for (route, ceiling) in [
        ("sarif-imports", 32 * MIB),
        ("coverage-imports", 16 * MIB),
        ("test-report-imports", 32 * MIB),
        ("build-sbom-imports", 32 * MIB),
    ] {
        let path = format!("/api/v1/repositories/{}/{route}", app.in_scope);
        let past = app
            .send(
                Method::POST,
                &path,
                As::Nobody,
                Some("application/xml"),
                b"x".to_vec(),
                Some(ceiling + 1),
            )
            .await;
        assert_eq!(past.status, StatusCode::PAYLOAD_TOO_LARGE, "{route}");
        assert_eq!(past.body["code"], "content-too-large");
        assert_eq!(
            past.detail(),
            format!("The request body is larger than the {ceiling} bytes this route accepts.")
        );
        let two_mib = app
            .send(
                Method::POST,
                &path,
                As::Nobody,
                Some("application/xml"),
                vec![b' '; 2 * MIB],
                Some(2 * MIB),
            )
            .await;
        assert_eq!(
            two_mib.status,
            StatusCode::UNAUTHORIZED,
            "{route}: {}",
            two_mib.body
        );
    }
}

/// A body that declares no length is counted as it is read, and refused past the ceiling — for a
/// caller the route admits, with a document that would otherwise be read.
#[tokio::test]
async fn a_body_declaring_no_length_is_counted_and_refused_past_the_ceiling() {
    let app = App::new("ceiling_counted").await;
    let key = app
        .declared("ledger-ci", "report_import", "coverage,test_report")
        .await;
    let mut huge = JACOCO.as_bytes().to_vec();
    huge.resize(16 * MIB + 1, b' ');
    let refused = app
        .coverage(
            As::Bearer(&key.secret),
            app.in_scope,
            "?format=jacoco",
            &huge,
        )
        .await;
    assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        refused.detail().contains("this route accepts"),
        "{}",
        refused.body
    );
    let mut within = JACOCO.as_bytes().to_vec();
    within.resize(16 * MIB, b' ');
    let read = app
        .coverage(
            As::Bearer(&key.secret),
            app.in_scope,
            "?format=jacoco",
            &within,
        )
        .await;
    assert_eq!(read.status, StatusCode::CREATED, "{}", read.body);
}

// ========================================================================================= reports

#[tokio::test]
async fn coverage_records_the_reports_own_totals_the_pipelines_word_and_the_documents_hash() {
    let app = App::new("coverage_recorded").await;
    let key = app
        .declared("ledger-ci", "report_import", "coverage,test_report")
        .await;
    let reply = app
        .coverage(
            As::Bearer(&key.secret),
            app.in_scope,
            "?format=jacoco&commit=4F2A9C1&branch=release/2.4",
            JACOCO.as_bytes(),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let body = &reply.body;
    assert_eq!(body["sourceSlug"], "ledger-ci");
    assert_eq!(body["repoId"], app.in_scope);
    assert_eq!(body["format"], "jacoco");
    assert_eq!(body["linesCovered"], 80);
    assert_eq!(body["linesTotal"], 100);
    assert_eq!(body["branchesCovered"], 15);
    assert_eq!(body["branchesTotal"], 20);
    assert_eq!(body["commit"], "4f2a9c1");
    assert_eq!(body["branch"], "release/2.4");
    assert_eq!(body["apiKeyId"], key.id);
    assert!(body["toolVersion"].is_null());
    // Its one package counts 1 of 10 against totals of 80 of 100: not kept, and said.
    assert_eq!(body["packagesState"], "inconsistent");
    let sha = body["documentSha256"].as_str().expect("sha").to_owned();
    assert_eq!(
        app.audited("COVERAGE_IMPORTED").await,
        [format!(
            "Coverage from source \"ledger-ci\" (jacoco) recorded for repository {}: lines 80/100, branches 15/20, no package kept (inconsistent), commit 4f2a9c1, branch release/2.4, sha256 {}.",
            app.in_scope,
            &sha[..12]
        )]
    );

    // lcov, declared: no branch counted is no branch figure — null on the wire, not 0 of 0.
    let lcov = app
        .upload(
            "coverage-imports",
            app.in_scope,
            "?format=lcov",
            As::Bearer(&key.secret),
            "text/plain",
            b"SF:a.ts\nDA:1,1\nDA:2,0\nend_of_record\n",
        )
        .await;
    assert_eq!(lcov.status, StatusCode::CREATED, "{}", lcov.body);
    assert_eq!(lcov.body["linesCovered"], 1);
    assert!(lcov.body["branchesTotal"].is_null());
    assert!(lcov.body["commit"].is_null());

    let admin = app.account("admin", Role::Admin).await;
    let history = app
        .get(
            &format!("/api/v1/repositories/{}/coverage-imports", app.in_scope),
            As::Bearer(&admin),
        )
        .await;
    assert_eq!(history.body[0]["format"], "lcov");
    assert_eq!(history.body[1], reply.body);
    let absent = app
        .get(
            "/api/v1/repositories/999999/coverage-imports",
            As::Bearer(&admin),
        )
        .await;
    assert_eq!(absent.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn coverage_keeps_its_packages_beside_its_totals_and_the_audit_counts_them() {
    let app = App::new("coverage_packages").await;
    let key = app.declared("orders-ci", "report_import", "coverage").await;
    let jacoco = concat!(
        r#"<report name="orders">"#,
        r#"<package name="org/example/orders/service"><counter type="LINE" missed="2" covered="8"/>"#,
        r#"<counter type="BRANCH" missed="1" covered="3"/></package>"#,
        r#"<package name="org/example/orders/generated"><counter type="LINE" missed="30" covered="0"/>"#,
        r#"</package><counter type="LINE" missed="32" covered="8"/>"#,
        r#"<counter type="BRANCH" missed="1" covered="3"/></report>"#
    );
    let reply = app
        .coverage(
            As::Bearer(&key.secret),
            app.in_scope,
            "?format=jacoco",
            jacoco.as_bytes(),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    assert_eq!(reply.body["packagesState"], "kept");
    let kept = imports::coverage_packages(&app.db, reply.body["id"].as_i64().expect("id"))
        .await
        .expect("packages");
    assert_eq!(
        kept,
        [
            (
                "org/example/orders/generated".to_owned(),
                0,
                30,
                Some(0),
                Some(0)
            ),
            (
                "org/example/orders/service".to_owned(),
                8,
                10,
                Some(3),
                Some(4)
            ),
        ]
    );
    let audited = app.audited("COVERAGE_IMPORTED").await;
    assert!(
        audited[0].contains("Coverage from source \"orders-ci\"")
            && audited[0].contains("2 package(s) kept")
    );
}

#[tokio::test]
async fn a_test_report_records_its_totals_and_suites_and_a_zip_of_them_is_one_import() {
    let app = App::new("test_report_recorded").await;
    let key = app
        .declared("ledger-ci", "report_import", "coverage,test_report")
        .await;
    let one = app
        .tests(
            As::Bearer(&key.secret),
            app.in_scope,
            "application/xml",
            JUNIT.as_bytes(),
        )
        .await;
    assert_eq!(one.status, StatusCode::CREATED, "{}", one.body);
    for (field, value) in [
        ("format", json!("junit")),
        ("documentsCount", json!(1)),
        ("suitesCount", json!(1)),
        ("testsCount", json!(3)),
        ("failuresCount", json!(1)),
        ("errorsCount", json!(0)),
        ("skippedCount", json!(1)),
    ] {
        assert_eq!(one.body[field], value, "{field}");
    }

    let other = br#"<testsuite name="com.example.OtherTest"><testcase name="x"><error/></testcase></testsuite>"#;
    let archive = zip(&[
        ("TEST-com.example.AppTest.xml", JUNIT.as_bytes()),
        ("TEST-com.example.OtherTest.xml", other),
        ("com.example.AppTest.txt", b"Tests run: 3"),
    ]);
    let zipped = app
        .tests(
            As::Bearer(&key.secret),
            app.in_scope,
            "application/zip",
            &archive,
        )
        .await;
    assert_eq!(zipped.status, StatusCode::CREATED, "{}", zipped.body);
    assert_eq!(zipped.body["format"], "junit-zip");
    assert_eq!(zipped.body["documentsCount"], 2);
    assert_eq!(zipped.body["testsCount"], 4);
    assert_eq!(zipped.body["errorsCount"], 1);
    let suites = imports::test_suites(&app.db, zipped.body["id"].as_i64().expect("id"))
        .await
        .expect("suites");
    assert_eq!(suites, ["com.example.AppTest", "com.example.OtherTest"]);
    assert_eq!(app.audited("TEST_REPORT_IMPORTED").await.len(), 2);
    assert!(app.audited("TEST_REPORT_IMPORTED").await[0].starts_with(&format!(
        "Test report from source \"ledger-ci\" (junit, 1 document(s)) recorded for repository {}: 1 suite(s), 3 test(s), 1 failed, 0 in error, 1 skipped, sha256 ",
        app.in_scope
    )));
    let auditor = app.account("auditor", Role::Auditor).await;
    let history = app
        .get(
            &format!("/api/v1/repositories/{}/test-report-imports", app.in_scope),
            As::Bearer(&auditor),
        )
        .await;
    assert_eq!(history.status, StatusCode::OK);
    assert_eq!(history.body[0]["format"], "junit-zip");
    assert_eq!(history.body.as_array().map(Vec::len), Some(2));
}

#[tokio::test]
async fn reports_a_session_is_not_a_source_and_a_key_without_report_import_never_reaches_the_route()
{
    let app = App::new("reports_callers").await;
    let admin = app.account("admin", Role::Admin).await;
    let session = app
        .coverage(
            As::Bearer(&admin),
            app.in_scope,
            "?format=jacoco",
            JACOCO.as_bytes(),
        )
        .await;
    assert_eq!(session.status, StatusCode::FORBIDDEN);
    assert!(session.detail().contains("a session is not a source"));
    let tests = app
        .tests(
            As::Bearer(&admin),
            app.in_scope,
            "application/xml",
            JUNIT.as_bytes(),
        )
        .await;
    assert_eq!(tests.status, StatusCode::FORBIDDEN);

    let sarif_key = app.declared("sarif-only", "sarif_import", "sarif").await;
    let missing = app
        .coverage(
            As::Bearer(&sarif_key.secret),
            app.in_scope,
            "?format=jacoco",
            JACOCO.as_bytes(),
        )
        .await;
    assert_eq!(missing.status, StatusCode::FORBIDDEN);
    assert!(missing.detail().contains("report_import"));
    let reader = app.key("reader", "read", None).await;
    let read = app
        .tests(
            As::Bearer(&reader.secret),
            app.in_scope,
            "application/xml",
            JUNIT.as_bytes(),
        )
        .await;
    assert_eq!(read.status, StatusCode::FORBIDDEN);
    assert_eq!(app.count("select count(*) from t_coverage_import").await, 0);
}

#[tokio::test]
async fn reports_a_key_no_enabled_source_is_declared_for_is_refused_before_the_repository_is_looked_at()
 {
    let app = App::new("reports_undeclared").await;
    app.declared("other-ci", "report_import", "coverage,test_report")
        .await;
    let stranger = app.key("stranger", "report_import", None).await;
    let refused = app
        .coverage(
            As::Bearer(&stranger.secret),
            app.in_scope,
            "?format=jacoco",
            JACOCO.as_bytes(),
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(
        refused.detail(),
        "This key is not declared as an enabled source."
    );
    // A repository that does not exist answers the same 403: the key is refused for what it is first.
    let absent = app
        .tests(
            As::Bearer(&stranger.secret),
            999_999,
            "application/xml",
            JUNIT.as_bytes(),
        )
        .await;
    assert_eq!(absent.status, StatusCode::FORBIDDEN);
    assert_eq!(app.audited("REPORT_IMPORT_REFUSED").await.len(), 2);

    let declared = app
        .declared("paused-ci", "report_import", "coverage,test_report")
        .await;
    fixtures::execute(
        &app.db,
        "update t_sarif_source set enabled = false where slug = 'paused-ci'",
    )
    .await
    .expect("paused");
    let paused = app
        .coverage(
            As::Bearer(&declared.secret),
            app.in_scope,
            "?format=jacoco",
            JACOCO.as_bytes(),
        )
        .await;
    assert_eq!(paused.status, StatusCode::FORBIDDEN);
    assert_eq!(app.audited("REPORT_IMPORT_REFUSED").await.len(), 3);
}

#[tokio::test]
async fn reports_a_kind_the_source_is_not_declared_for_is_refused_before_its_scope() {
    let app = App::new("reports_kind").await;
    let coverage_only = app
        .declared("coverage-only", "sarif_import,report_import", "coverage")
        .await;
    let refused = app
        .tests(
            As::Bearer(&coverage_only.secret),
            app.in_scope,
            "application/xml",
            JUNIT.as_bytes(),
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(
        refused.detail(),
        "Source \"coverage-only\" is not declared to deliver test_report; the platform governor declares what a source may deliver."
    );
    let outside = app
        .tests(
            As::Bearer(&coverage_only.secret),
            app.out_of_scope,
            "application/xml",
            JUNIT.as_bytes(),
        )
        .await;
    assert_eq!(
        outside.status,
        StatusCode::FORBIDDEN,
        "the kind's 403, before the scope"
    );
    assert_eq!(app.audited("REPORT_IMPORT_REFUSED").await.len(), 2);
    assert_eq!(
        app.count("select count(*) from t_test_report_import").await,
        0
    );
}

#[tokio::test]
async fn reports_a_repository_hidden_absent_or_outside_the_scope_answers_as_absent() {
    let app = App::new("reports_absent").await;
    let key = app
        .declared("ledger-ci", "report_import", "coverage,test_report")
        .await;
    let restricted = app
        .key("one-repo", "report_import", Some(app.in_scope))
        .await;
    app.declare("one-repo", &restricted, "coverage", "").await;
    let absent = app
        .coverage(
            As::Bearer(&key.secret),
            999_999,
            "?format=jacoco",
            JACOCO.as_bytes(),
        )
        .await;
    let hidden = app
        .coverage(
            As::Bearer(&restricted.secret),
            app.also_in_scope,
            "?format=jacoco",
            JACOCO.as_bytes(),
        )
        .await;
    let before = app.audited("REPORT_IMPORT_REFUSED").await.len();
    let outside = app
        .coverage(
            As::Bearer(&key.secret),
            app.out_of_scope,
            "?format=jacoco",
            JACOCO.as_bytes(),
        )
        .await;
    for reply in [&absent, &hidden, &outside] {
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
    }
    assert_eq!(
        hidden.detail(),
        absent
            .detail()
            .replace("999999", &app.also_in_scope.to_string())
    );
    assert_eq!(
        outside.detail(),
        absent
            .detail()
            .replace("999999", &app.out_of_scope.to_string())
    );
    assert_eq!(
        app.audited("REPORT_IMPORT_REFUSED").await.len(),
        before + 1,
        "out of scope is a claim, and audited"
    );
    let own = app
        .coverage(
            As::Bearer(&restricted.secret),
            app.in_scope,
            "?format=jacoco",
            JACOCO.as_bytes(),
        )
        .await;
    assert_eq!(own.status, StatusCode::CREATED, "{}", own.body);
}

#[tokio::test]
async fn reports_a_body_that_does_not_read_as_its_declared_format_or_no_format_declared() {
    let app = App::new("reports_malformed").await;
    let key = app
        .declared("ledger-ci", "report_import", "coverage,test_report")
        .await;
    let who = As::Bearer(&key.secret);
    let undeclared = app.coverage(who, app.in_scope, "", JACOCO.as_bytes()).await;
    assert_eq!(undeclared.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        undeclared.detail(),
        "Declare the report's format as one of jacoco, cobertura, lcov."
    );
    let cobertura = app
        .coverage(who, app.in_scope, "?format=cobertura", JACOCO.as_bytes())
        .await;
    assert!(cobertura.detail().contains("not <coverage>"));
    let lcov = app
        .coverage(who, app.in_scope, "?format=lcov", JACOCO.as_bytes())
        .await;
    assert_eq!(lcov.status, StatusCode::BAD_REQUEST);
    let not_zip = app
        .tests(who, app.in_scope, "application/zip", JUNIT.as_bytes())
        .await;
    assert!(not_zip.detail().contains("not a zip archive"));
    let cut = app
        .tests(
            who,
            app.in_scope,
            "application/xml",
            br#"<testsuite name="s"><testcase name="a">"#,
        )
        .await;
    assert!(cut.detail().contains("not well-formed"), "{}", cut.body);
    let commit = app
        .coverage(
            who,
            app.in_scope,
            "?format=jacoco&commit=main",
            JACOCO.as_bytes(),
        )
        .await;
    assert!(commit.detail().contains("hexadecimal"));
    let branch = app
        .coverage(
            who,
            app.in_scope,
            &format!("?format=jacoco&branch={}", "b".repeat(256)),
            JACOCO.as_bytes(),
        )
        .await;
    assert_eq!(branch.status, StatusCode::BAD_REQUEST);
    let two_mib = app
        .coverage(who, app.in_scope, "?format=jacoco", &vec![b' '; 2 * MIB])
        .await;
    assert_eq!(
        two_mib.status,
        StatusCode::BAD_REQUEST,
        "the route keeps its own ceiling: read, and refused as XML"
    );
    let empty_report = app
        .coverage(who, app.in_scope, "?format=jacoco", br#"<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd"><report name="x"/>"#)
        .await;
    assert!(empty_report.detail().contains("counts no line"));
    let no_case = app
        .tests(
            who,
            app.in_scope,
            "application/xml",
            br#"<testsuites name="empty"/>"#,
        )
        .await;
    assert!(no_case.detail().contains("holds no test case"));
    let nothing = app.coverage(who, app.in_scope, "?format=jacoco", b"").await;
    assert_eq!(nothing.status, StatusCode::BAD_REQUEST);
    assert_eq!(app.count("select count(*) from t_coverage_import").await, 0);
    assert_eq!(
        app.count("select count(*) from t_test_report_import").await,
        0
    );
}

/// XXE and the billion laughs: refused for the internal subset, the file never read, nothing recorded.
#[tokio::test]
async fn reports_an_external_entity_or_an_expansion_is_refused_and_never_reaches_the_answer() {
    let app = App::new("reports_xxe").await;
    let key = app
        .declared("ledger-ci", "report_import", "coverage,test_report")
        .await;
    let secret = std::env::temp_dir().join(format!("vectispire-xxe-{}.txt", uuid::Uuid::new_v4()));
    std::fs::write(&secret, "database password hunter2").expect("secret");
    let uri = format!("file://{}", secret.display());
    let document = format!(
        r#"<?xml version="1.0"?><!DOCTYPE report [<!ENTITY xxe SYSTEM "{uri}">]><report name="&xxe;"><counter type="LINE" missed="0" covered="1"/></report>"#
    );
    let coverage = app
        .coverage(
            As::Bearer(&key.secret),
            app.in_scope,
            "?format=jacoco",
            document.as_bytes(),
        )
        .await;
    assert_eq!(coverage.status, StatusCode::BAD_REQUEST);
    assert!(
        coverage.detail().contains("internal DTD subset"),
        "{}",
        coverage.body
    );
    assert!(!coverage.detail().contains("hunter2"));
    let junit = format!(
        r#"<!DOCTYPE testsuite [<!ENTITY xxe SYSTEM "{uri}">]><testsuite name="s"><testcase name="&xxe;"/></testsuite>"#
    );
    let tests = app
        .tests(
            As::Bearer(&key.secret),
            app.in_scope,
            "application/xml",
            junit.as_bytes(),
        )
        .await;
    assert_eq!(tests.status, StatusCode::BAD_REQUEST);
    assert!(!tests.detail().contains("hunter2"));
    let mut entities = String::from("<!ENTITY l0 \"lol\">");
    for i in 1..10 {
        entities.push_str(&format!(
            "<!ENTITY l{i} \"{}\">",
            format!("&l{};", i - 1).repeat(10)
        ));
    }
    let laughs =
        format!(r#"<?xml version="1.0"?><!DOCTYPE report [{entities}]><report name="&l9;"/>"#);
    let bomb = app
        .coverage(
            As::Bearer(&key.secret),
            app.in_scope,
            "?format=jacoco",
            laughs.as_bytes(),
        )
        .await;
    assert_eq!(bomb.status, StatusCode::BAD_REQUEST);
    assert!(bomb.detail().contains("internal DTD subset"));
    std::fs::remove_file(&secret).ok();
    assert_eq!(app.count("select count(*) from t_coverage_import").await, 0);
}

#[tokio::test]
async fn reports_a_zip_bomb_is_refused_while_it_inflates_and_records_nothing() {
    let app = App::new("reports_zip_bomb").await;
    let key = app
        .declared("ledger-ci", "report_import", "coverage,test_report")
        .await;
    let mut content = br#"<testsuite name="s">"#.to_vec();
    content.resize(content.len() + 40 * MIB, b' ');
    content.extend_from_slice(br#"<testcase name="t"/></testsuite>"#);
    let archive = zip(&[("TEST-bomb.xml", &content)]);
    assert!(
        archive.len() < 1_000_000,
        "well under the route's ceiling once deflated"
    );
    let reply = app
        .tests(
            As::Bearer(&key.secret),
            app.in_scope,
            "application/zip",
            &archive,
        )
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        reply.detail(),
        "Entry TEST-bomb.xml inflates past 33554432 bytes."
    );
    assert_eq!(
        app.count("select count(*) from t_test_report_import").await,
        0
    );
}

// ====================================================================================== build SBOM

#[tokio::test]
async fn sbom_completes_the_newest_scan_each_row_saying_who_listed_it() {
    let app = App::new("sbom_newest").await;
    let older = app.scan(app.in_scope, "main", hours_ago(30)).await;
    let newest = app.scan(app.in_scope, "main", hours_ago(2)).await;
    let before = app.inventory(newest).await;
    assert_eq!(before["spring-core"], "UNKNOWN scanner");
    assert!(!before.contains_key("snakeyaml"));

    let key = app.declared("ledger-ci", "report_import", "sbom").await;
    let reply = app
        .sbom(As::Bearer(&key.secret), app.in_scope, LEDGER_BOM)
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let body = &reply.body;
    assert_eq!(body["repoId"], app.in_scope);
    assert_eq!(body["specVersion"], "1.6");
    assert_eq!(body["tool"], "org.cyclonedx cyclonedx-maven-plugin 2.9.1");
    assert_eq!(body["componentsCount"], 10);
    assert_eq!(body["commit"], "4f2a9c1");
    assert_eq!(body["branch"], "main");
    assert_eq!(body["completedScanId"], newest);

    assert_eq!(
        app.inventory(newest).await,
        entries(&[
            ("ledger-model", "1.4.0 both"),
            ("spring-core", "6.1.14 both"),
            ("jackson-databind", "2.17.2 both"),
            ("logback-classic", "1.5.8 both"),
            ("left-pad", "1.3.0 scanner"),
            ("spring-jcl", "6.1.14 build"),
            ("jackson-annotations", "2.17.2 build"),
            ("jackson-core", "2.17.2 build"),
            ("snakeyaml", "2.2 build"),
            ("logback-core", "1.5.8 build"),
            ("slf4j-api", "2.0.16 build"),
        ])
    );
    let history_stays = app.inventory(older).await;
    assert_eq!(
        history_stays["spring-core"], "UNKNOWN scanner",
        "only the newest scan moves on an import"
    );
    assert_eq!(history_stays.len(), 5);

    let auditor = app.account("auditor", Role::Auditor).await;
    let history = app
        .get(
            &format!("/api/v1/repositories/{}/build-sbom-imports", app.in_scope),
            As::Bearer(&auditor),
        )
        .await;
    assert_eq!(history.body.as_array().map(Vec::len), Some(1));
    assert_eq!(history.body[0], reply.body);
    let absent = app
        .get(
            "/api/v1/repositories/999999/build-sbom-imports",
            As::Bearer(&auditor),
        )
        .await;
    assert_eq!(absent.status, StatusCode::NOT_FOUND);
    let sha = body["documentSha256"].as_str().expect("sha");
    assert_eq!(
        app.audited("BUILD_SBOM_IMPORTED").await,
        [format!(
            "Build SBOM from source \"ledger-ci\" (CycloneDX 1.6, org.cyclonedx cyclonedx-maven-plugin 2.9.1) recorded for repository {}: 10 component(s), scan {newest} completed, commit 4f2a9c1, branch main, sha256 {}.",
            app.in_scope,
            &sha[..12]
        )]
    );
}

#[tokio::test]
async fn sbom_later_scans_are_completed_another_branch_is_not_and_a_newer_sbom_gives_rows_back() {
    let app = App::new("sbom_later").await;
    let key = app.declared("ledger-ci", "report_import", "sbom").await;
    app.scan(app.in_scope, "main", hours_ago(5)).await;
    assert_eq!(
        app.sbom(As::Bearer(&key.secret), app.in_scope, LEDGER_BOM)
            .await
            .status,
        StatusCode::CREATED
    );

    let nightly = app.scan(app.in_scope, "main", hours_ago(1)).await;
    let completed = app.inventory(nightly).await;
    assert_eq!(completed["spring-core"], "6.1.14 both");
    assert_eq!(completed["snakeyaml"], "2.2 build");
    let feature = app.scan(app.in_scope, "feature/reports", now()).await;
    let alone = app.inventory(feature).await;
    assert_eq!(alone["spring-core"], "UNKNOWN scanner");
    assert!(!alone.contains_key("snakeyaml"));

    // The next build dropped jackson: its rows are the scanner's again, its transitive ones gone.
    let mut bom: Value = serde_json::from_slice(LEDGER_BOM).expect("bom");
    let kept: Vec<Value> = bom["components"]
        .as_array()
        .expect("components")
        .iter()
        .filter(|c| {
            !c["group"]
                .as_str()
                .unwrap_or("")
                .starts_with("com.fasterxml")
        })
        .cloned()
        .collect();
    bom["components"] = Value::Array(kept);
    let rescanned = app
        .scan(app.in_scope, "main", now() + Duration::seconds(1))
        .await;
    let reply = app
        .sbom(
            As::Bearer(&key.secret),
            app.in_scope,
            &serde_json::to_vec(&bom).expect("json"),
        )
        .await;
    assert_eq!(reply.body["completedScanId"], rescanned, "{}", reply.body);
    let after = app.inventory(rescanned).await;
    assert_eq!(after["jackson-databind"], "UNKNOWN scanner");
    assert!(!after.contains_key("jackson-core") && !after.contains_key("jackson-annotations"));
    assert_eq!(after["spring-core"], "6.1.14 both");
    let restored = fixtures::components(&app.db, rescanned)
        .await
        .expect("rows")
        .into_iter()
        .find(|row| row.name == "jackson-databind")
        .expect("jackson-databind");
    assert_eq!(
        restored.purl.as_deref(),
        Some("pkg:maven/com.fasterxml.jackson.core/jackson-databind")
    );
    assert_eq!(restored.build_sbom_id, None);
    assert_eq!(restored.scanned_version, None);
}

#[tokio::test]
async fn sbom_a_scan_purged_after_indexing_is_completed_one_that_kept_nothing_is_not() {
    let app = App::new("sbom_purged").await;
    let key = app.declared("ledger-ci", "report_import", "sbom").await;
    let indexed = app.scan(app.in_scope, "main", hours_ago(3)).await;
    fixtures::execute(
        &app.db,
        &format!("update t_scan set sbom = null where id = {indexed}"),
    )
    .await
    .expect("purged");
    let reply = app
        .sbom(As::Bearer(&key.secret), app.in_scope, LEDGER_BOM)
        .await;
    assert_eq!(reply.body["completedScanId"], indexed);
    assert_eq!(app.inventory(indexed).await["snakeyaml"], "2.2 build");

    let nothing = fixtures::history_scan(
        &app.db,
        &HistoryScan {
            repository: Some(app.in_scope),
            container: None,
            status: "completed",
            created_at: hours_ago(1),
            sbom: None,
            examined_types: Some("secret"),
            plugin_steps: None,
            version: None,
            detected_languages: None,
        },
    )
    .await
    .expect("scan");
    let again = app
        .sbom(As::Bearer(&key.secret), app.in_scope, LEDGER_BOM)
        .await;
    assert_eq!(again.status, StatusCode::CREATED);
    assert!(again.body["completedScanId"].is_null());
    assert!(
        app.inventory(nothing).await.is_empty(),
        "the build does not stand in for a scan that kept nothing"
    );
}

#[tokio::test]
async fn sbom_with_no_scan_to_complete_is_kept_and_completes_the_first_scan() {
    let app = App::new("sbom_first").await;
    let key = app.declared("ledger-ci", "report_import", "sbom").await;
    let reply = app
        .sbom(As::Bearer(&key.secret), app.in_scope, LEDGER_BOM)
        .await;
    assert_eq!(reply.status, StatusCode::CREATED);
    assert!(reply.body["completedScanId"].is_null());
    assert!(app.audited("BUILD_SBOM_IMPORTED").await[0].contains("no scan completed yet"));
    let first = app.scan(app.in_scope, "main", now()).await;
    let inventory = app.inventory(first).await;
    assert_eq!(inventory.len(), 11);
    assert_eq!(inventory["slf4j-api"], "2.0.16 build");
}

#[tokio::test]
async fn sbom_refusals_in_0017s_order() {
    let app = App::new("sbom_refusals").await;
    let admin = app.account("admin", Role::Admin).await;
    let session = app
        .upload(
            "build-sbom-imports",
            app.in_scope,
            "",
            As::Bearer(&admin),
            "application/json",
            LEDGER_BOM,
        )
        .await;
    assert_eq!(session.status, StatusCode::FORBIDDEN);
    assert!(session.detail().contains("a session is not a source"));
    let reader = app.key("reader", "read", None).await;
    assert_eq!(
        app.sbom(As::Bearer(&reader.secret), app.in_scope, LEDGER_BOM)
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    let stranger = app.key("stranger", "report_import", None).await;
    let undeclared = app
        .sbom(As::Bearer(&stranger.secret), app.in_scope, LEDGER_BOM)
        .await;
    assert!(
        undeclared
            .detail()
            .contains("not declared as an enabled source")
    );
    let coverage_only = app
        .declared("coverage-only", "report_import", "coverage")
        .await;
    let kind = app
        .sbom(As::Bearer(&coverage_only.secret), app.in_scope, LEDGER_BOM)
        .await;
    assert_eq!(kind.status, StatusCode::FORBIDDEN);
    assert!(kind.detail().contains("not declared to deliver sbom"));
    assert_eq!(app.audited("REPORT_IMPORT_REFUSED").await.len(), 2);

    let key = app.declared("ledger-ci", "report_import", "sbom").await;
    let outside = app
        .sbom(As::Bearer(&key.secret), app.out_of_scope, LEDGER_BOM)
        .await;
    assert_eq!(
        outside.detail(),
        format!("No repository {}.", app.out_of_scope)
    );
    let absent = app.sbom(As::Bearer(&key.secret), 999_999, LEDGER_BOM).await;
    assert_eq!(absent.detail(), "No repository 999999.");
    assert!(
        app.audited("REPORT_IMPORT_REFUSED").await[2]
            .contains(&format!("not declared for repository {}", app.out_of_scope))
    );
    assert_eq!(app.count("select count(*) from t_build_sbom").await, 0);
}

#[tokio::test]
async fn sbom_what_is_not_cyclonedx_lists_nothing_or_too_much_is_a_400_in_words() {
    let app = App::new("sbom_documents").await;
    let key = app.declared("ledger-ci", "report_import", "sbom").await;
    let who = As::Bearer(&key.secret);
    assert!(
        app.sbom(who, app.in_scope, LEDGER_SYFT.as_bytes())
            .await
            .detail()
            .contains("Only CycloneDX JSON is read")
    );
    let mut old: Value = serde_json::from_slice(LEDGER_BOM).expect("bom");
    old["specVersion"] = json!("1.3");
    assert!(
        app.sbom(who, app.in_scope, &serde_json::to_vec(&old).expect("json"))
            .await
            .detail()
            .contains("specVersion \"1.3\"")
    );
    let mut nothing: Value = serde_json::from_slice(LEDGER_BOM).expect("bom");
    nothing
        .as_object_mut()
        .expect("object")
        .remove("components");
    assert!(
        app.sbom(
            who,
            app.in_scope,
            &serde_json::to_vec(&nothing).expect("json")
        )
        .await
        .detail()
        .contains("no \"components\"")
    );
    let many: Vec<String> = (0..=50_000)
        .map(|i| format!(r#"{{"name":"c{i}"}}"#))
        .collect();
    let too_many = format!(
        r#"{{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{}]}}"#,
        many.join(",")
    );
    assert!(
        app.sbom(who, app.in_scope, too_many.as_bytes())
            .await
            .detail()
            .contains("more than 50000 components")
    );
    assert_eq!(app.count("select count(*) from t_build_sbom").await, 0);
    assert!(app.audited("BUILD_SBOM_IMPORTED").await.is_empty());
}

// ======================================================================================== histories

#[tokio::test]
async fn a_history_pages_on_request_and_its_404_comes_before_its_window() {
    let app = App::new("history_window").await;
    let key = app.declared("ledger-ci", "report_import", "coverage").await;
    for _ in 0..3 {
        app.coverage(
            As::Bearer(&key.secret),
            app.in_scope,
            "?format=jacoco",
            JACOCO.as_bytes(),
        )
        .await;
    }
    let admin = app.account("admin", Role::Admin).await;
    let path = format!("/api/v1/repositories/{}/coverage-imports", app.in_scope);
    let all = app.get(&path, As::Bearer(&admin)).await;
    assert_eq!(all.body.as_array().map(Vec::len), Some(3));
    let page = app
        .get(&format!("{path}?limit=2&offset=2"), As::Bearer(&admin))
        .await;
    assert_eq!(page.body.as_array().map(Vec::len), Some(1));
    assert_eq!(page.body[0]["id"], all.body[2]["id"]);
    for (query, detail) in [
        ("?limit=501", "The limit is between 1 and 500."),
        (
            "?limit=2&offset=1",
            "The offset is zero or a multiple of the limit.",
        ),
        (
            "?offset=2",
            "An offset is read with a limit; without either, the whole list is answered.",
        ),
        ("?limit=x", "Failed to convert 'limit' with value: 'x'"),
    ] {
        let refused = app.get(&format!("{path}{query}"), As::Bearer(&admin)).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(refused.detail(), detail);
    }
    let hidden = app
        .get(
            "/api/v1/repositories/999999/coverage-imports?limit=501",
            As::Bearer(&admin),
        )
        .await;
    assert_eq!(
        hidden.status,
        StatusCode::NOT_FOUND,
        "the repository's 404 says nothing of the window"
    );

    // A reader whose visibility does not reach the repository: 404, as absent.
    vectispire_storage::settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("restricted");
    let developer = app.account("dev", Role::User).await;
    let unseen = app.get(&path, As::Bearer(&developer)).await;
    assert_eq!(unseen.status, StatusCode::NOT_FOUND);
    assert_eq!(unseen.detail(), format!("No repository {}.", app.in_scope));
}
