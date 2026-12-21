//! A Java installation, filled the way people filled it, and the checks a converted one must pass — shared by
//! `tests/java_migration.rs` (one server) and `tests/java_migration_cross.rs` (MySQL ↔ PostgreSQL).
//!
//! **The Java database is a Java one**: Java's Flyway files and Flyway's history
//! (`fixtures::java_database`, proven row for row against the real Flyway by `tests/database.rs`). Its rows
//! are written through this control plane's own routes — sign-in, API keys, SSH keys, triage — since its
//! storage reads Java's schema at the version Rust's baseline reproduces: the audit chain is then the chain
//! those actions really write, and the sealed values are sealed as they are in production.

#![allow(
    dead_code,
    unreachable_pub,
    clippy::expect_used,
    clippy::too_many_lines
)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_crypto::{Context, EncryptionKey, open};
use vectispire_domain::role::Role;
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_server::clock::Clock;
use vectispire_server::migration::{self, Endpoint, MigrationError, Options, Side, Summary};
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures::{self, BacklogIssue};
use vectispire_storage::{Database, java_schema, mfa, migrate, owasp, users};

pub const PASSWORD: &str = "a long enough passphrase";
pub const TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
/// The forge connection a discovery listed `acme/api` under, imported as two targets (Java V103/V104).
pub const FORGE_CONNECTION: &str = "4a7f8f3e-2f1c-4c55-9d39-5b8e1f0c0a01";
const PEM: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----";

/// Fingerprints of the issues a Rust migration rewrites: two whose severity Java stored as typed, one
/// whose exception waits for its approver.
pub const SPELLED_HIGH: &str = "5e7e417a01";
pub const SPELLED_CRITICAL: &str = "5e7e417a02";
pub const WAITING_EXCEPTION: &str = "5e7e417a03";

pub fn now() -> Instant {
    Instant::utc(2026, 9, 1, 10, 0, 0).expect("instant")
}

/// The id of the HTTPS token the Java installation holds.
pub const GIT_TOKEN: &str = "7d0c2f5e-1111-4222-8333-444455556666";

pub fn key() -> EncryptionKey {
    EncryptionKey::derive(&base64::engine::general_purpose::STANDARD.encode([7_u8; 32]))
        .expect("key")
}

pub fn server_url() -> String {
    std::env::var("VECTISPIRE_TEST_DB_URL")
        .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one")
}

/// An HTTP client on one database's control plane.
pub struct App {
    pub router: Router,
    pub db: Database,
}

pub struct Reply {
    pub status: StatusCode,
    pub body: Value,
}

impl App {
    pub fn on(db: &Database) -> Self {
        let state = AppState::builder(db.clone(), Clock::fixed(now()), vec![key()])
            .build()
            .expect("state");
        Self {
            router: router(state, None)
                .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242)))),
            db: db.clone(),
        }
    }

    pub async fn call(
        &self,
        method: Method,
        path: &str,
        auth: Option<(&str, &str)>,
        body: Option<Value>,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::USER_AGENT, "switch-test");
        if let Some((name, value)) = auth {
            request = request.header(name, value);
        }
        let request = match body {
            Some(body) => request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .expect("request");
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        Reply {
            status,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    pub async fn login(&self, name: &str) -> Reply {
        self.call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({"username": name, "password": PASSWORD})),
        )
        .await
    }

    pub async fn token(&self, name: &str) -> String {
        let reply = self.login(name).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        reply.body["token"].as_str().expect("token").to_owned()
    }

    pub async fn as_admin(
        &self,
        method: Method,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> Reply {
        let bearer = format!("Bearer {token}");
        self.call(method, path, Some(("authorization", &bearer)), body)
            .await
    }
}

/// What the Java installation holds, to be found again after the conversion.
pub struct Installation {
    pub db: Database,
    pub url: String,
    pub api_key: String,
    /// The administrator's session opened on the Java database, carried by the switch.
    pub session: String,
    pub ssh_key: String,
    pub mfa_account: i64,
    pub issue: i64,
    pub highest_account: i64,
    pub version: u32,
    pub reopenings_since: Option<Instant>,
    /// The targets of `acme/api`, one per branch: `main`, then `develop`.
    pub forge_targets: [i64; 2],
    /// A standing triage rule (V106) whose decision `issue` carries, with the history entry naming it.
    pub triage_rule: i64,
    pub contact: Contact,
}

/// A checklist contact as Java linked it — per project — on a project whose latest revision fills
/// `template`, an earlier one having filled `left_template`, of a greater id; and the same profile linked
/// on `bare_project`, which has no checklist.
#[derive(Debug, Clone, Copy)]
pub struct Contact {
    pub project: i64,
    pub template: i64,
    pub left_template: i64,
    pub bare_project: i64,
}

/// A Java database on the server `url` names, filled across the main modules.
pub async fn java_installation(url: &str, name: &str) -> Installation {
    let db = fixtures::java_database(url, name)
        .await
        .expect("a Java database");
    let app = App::on(&db);
    let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
    users::insert(
        &db,
        "admin",
        Some("admin@example.org"),
        Role::Admin,
        &hash,
        false,
        now(),
    )
    .await
    .expect("admin");
    // An account with its second factor: the secret and the codes sealed under the key, bound to its id.
    let mfa_account = users::insert(&db, "carol", None, Role::User, &hash, false, now())
        .await
        .expect("carol");
    let sealed_secret = vectispire_crypto::Keyring::from(key())
        .seal(TOTP_SECRET, &Context::totp_secret(mfa_account))
        .expect("sealed");
    let sealed_codes = vectispire_crypto::Keyring::from(key())
        .seal("[\"a\",\"b\"]", &Context::mfa_backup_codes(mfa_account))
        .expect("sealed");
    assert!(
        mfa::enable(
            &db,
            vectispire_kernel::ids::UserId(mfa_account),
            &sealed_secret,
            &sealed_codes,
            1,
            now()
        )
        .await
        .expect("enrolled")
    );

    // An HTTPS token as Java sealed it: for its row alone, its host no part of its place. Every Java
    // installation that clones over HTTPS holds one, and the census counts it with what no key opens —
    // the conversion must carry it, not refuse the database over it.
    let sealed_token = vectispire_crypto::Keyring::from(key())
        .seal("glpat-java", &Context::git_token_without_host(GIT_TOKEN))
        .expect("sealed");
    fixtures::execute_bound(
        &db,
        "insert into t_git_token (id, name, host, username, token, created_at) values (?, 'forge', 'git.example.test', 'ci', ?, current_timestamp)",
        &[GIT_TOKEN, &sealed_token],
    )
    .await
    .expect("a token");

    // A session row as Rust writes it names two columns of Rust's own (V5, `public_id` and
    // `second_factor`): lent to the Java database while the routes fill it, and taken back before anything
    // converts it — the session rows stay, Java-shaped, for the conversion to carry.
    fixtures::execute(
        &db,
        "alter table t_session add column public_id varchar(32), add column second_factor boolean not null default false",
    )
    .await
    .expect("lent");
    // The sign-in reads the account's view and language (V17 and V18, `t_user.view_mode` and
    // `t_user.interface_language`): lent and taken back the same way.
    fixtures::execute(
        &db,
        "alter table t_user add column view_mode varchar(16), add column interface_language varchar(8)",
    )
        .await
        .expect("lent");
    // An audited route holds its entry in its own transaction (V19, `t_audit_held`) and moves it into the
    // chain once it has committed: the table is lent empty, and taken back empty — nothing held is left in it
    // for the conversion, which never reads it.
    let held_at = match db.engine() {
        vectispire_storage::Engine::MySql => "datetime(6)",
        vectispire_storage::Engine::Postgres => "timestamp with time zone",
    };
    fixtures::execute(
        &db,
        &format!(
            "create table t_audit_held (id char(36) not null primary key, held_at {held_at} not null,
                 operation_type varchar(64) not null, resource_id text, description text not null,
                 user_id text, ip_address text, user_agent text, security_event varchar(64))"
        ),
    )
    .await
    .expect("lent");
    let token = app.token("admin").await;
    let issued = app
        .as_admin(
            Method::POST,
            "/api/v1/api-keys",
            &token,
            Some(json!({"name": "pipeline", "scopes": ["read"], "expiresInDays": 365})),
        )
        .await;
    assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.body);
    let api_key = issued.body["secret"].as_str().expect("secret").to_owned();
    let created = app
        .as_admin(
            Method::POST,
            "/api/v1/ssh-keys",
            &token,
            Some(json!({"name": "deploy", "privateKey": PEM, "publicKey": "ssh-ed25519 AAAA deploy"})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let ssh_key = created.body["id"].as_str().expect("id").to_owned();

    // A target, a scan, an issue, and its triage — an event, the audit entry, the issue's columns.
    let repository = fixtures::repository(&db, "https://git.example.org/shop.git", "shop")
        .await
        .expect("repository");
    fixtures::scan(&db, repository, "completed", now())
        .await
        .expect("scan");
    // Java cloned `git://` from anywhere; 2.0.0 refuses it past loopback, and the conversion names it.
    fixtures::repository(&db, "git://git.example.org/legacy.git", "legacy")
        .await
        .expect("a git:// repository");
    let issue = fixtures::backlog_issue(
        &db,
        &BacklogIssue {
            repository: Some(repository),
            container: None,
            fingerprint: "f1d0c0ffee",
            kind: "vulnerability",
            severity: Some("high"),
            identifier: "CVE-2026-1",
            package_name: Some("openssl"),
            file_path: None,
            owasp_category: None,
            kev: true,
            direct: None,
            epss: Some(0.42),
            triage_status: "under_review",
            state: "open",
            first_seen_at: now() - Duration::days(3),
            last_seen_at: now(),
            resolved_at: None,
        },
    )
    .await
    .expect("issue");
    // The route answers with the issue as Rust reads it, which names a column of Rust's own (V3,
    // `suppressed_in_source`): lent to the Java database for the call, and taken back before anything
    // converts it — the Java schema stays Java's, the write and its audit entry are the route's.
    // V12's acceptance columns are lent the same way: the route writes them with every decision.
    // Rust's `${ts}`: a timestamp read in UTC, which PostgreSQL spells with its time zone — lent as anything
    // else, the route's write is refused by the driver and the call answers 500.
    let ts = match db.engine() {
        vectispire_storage::Engine::MySql => "timestamp(6) null",
        vectispire_storage::Engine::Postgres => "timestamp with time zone",
    };
    fixtures::execute(
        &db,
        &format!(
            "alter table t_issue add column suppressed_in_source varchar(500), add column triage_requested_by varchar(255),
                                 add column triage_requested_at {ts}, add column triage_approved_by varchar(255),
                                 add column triage_approved_at {ts}, add column triage_approval varchar(16)"
        ),
    )
    .await
    .expect("lent");
    let triaged = app
        .as_admin(
            Method::POST,
            &format!("/api/v1/issues/{issue}/triage"),
            &token,
            Some(json!({"status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
                        "comment": "Behind the gateway — « été »."})),
        )
        .await;
    assert_eq!(triaged.status, StatusCode::OK, "{}", triaged.body);
    // 2.1 queues an accepted risk for a second person; Java 1.0 settled an administrator's at once. The row
    // and its history entry are made what Java wrote, so the conversion meets a Java acceptance — which V10
    // must mark legacy, never four-eyes.
    for statement in [
        format!(
            "update t_issue set triage_status = 'not_affected', triage_requested_status = null where id = {issue}"
        ),
        format!(
            "update t_issue_triage_event set to_status = 'not_affected', requested_status = null where issue_id = {issue}"
        ),
    ] {
        fixtures::execute(&db, &statement)
            .await
            .expect("as Java wrote it");
    }
    fixtures::execute(
        &db,
        "alter table t_issue drop column suppressed_in_source, drop column triage_requested_by,
                             drop column triage_requested_at, drop column triage_approved_by,
                             drop column triage_approved_at, drop column triage_approval",
    )
    .await
    .expect("taken back");
    fixtures::execute(
        &db,
        "alter table t_session drop column public_id, drop column second_factor",
    )
    .await
    .expect("taken back");
    fixtures::execute(
        &db,
        "alter table t_user drop column view_mode, drop column interface_language",
    )
    .await
    .expect("taken back");
    assert_eq!(
        fixtures::scalar(&db, "select count(*) from t_audit_held")
            .await
            .expect("counted"),
        0,
        "every held entry moved into the chain"
    );
    fixtures::execute(&db, "drop table t_audit_held")
        .await
        .expect("taken back");

    // A standing triage rule (V106), active, whose decision the issue carries and whose history entry names it:
    // the conversion carries the rule, the issue's key onto it and the entry's.
    fixtures::execute(
        &db,
        &format!(
            "insert into t_triage_rule (state, finding_type, identifier, path_glob, tool, repository_id, project_id, status,
                                        justification, comment, expires_at, proposed_by, proposed_by_id, proposed_at,
                                        approved_by, approved_at, revision)
             values ('active', 'vulnerability', 'CVE-2026-1', 'lib/**', null, {repository}, null, 'not_affected',
                     'component_not_present', 'Shaded out.', '2027-01-15 00:00:00', 'carol', {mfa_account},
                     '2026-08-01 09:00:00', 'admin', '2026-08-02 10:30:00', 1)"
        ),
    )
    .await
    .expect("a standing rule");
    let triage_rule = fixtures::scalar(&db, "select max(id) from t_triage_rule")
        .await
        .expect("the rule's id");
    fixtures::execute(
        &db,
        &format!("update t_issue set triage_rule_id = {triage_rule} where id = {issue}"),
    )
    .await
    .expect("the issue names it");
    fixtures::execute(
        &db,
        &format!(
            "insert into t_issue_triage_event (issue_id, from_status, to_status, origin, occurred_at, rule_id)
             values ({issue}, 'under_review', 'will_not_fix', 'rule', '2026-08-03 00:00:00', {triage_rule})"
        ),
    )
    .await
    .expect("the history names it");

    // A checklist template with its source document (bytes), and a message waiting in the outbox.
    fixtures::execute(
        &db,
        "insert into t_checklist_template (slug, name, created_at, created_by) values ('iso', 'ISO 27001', '2026-08-01 10:00:00', 'admin')",
    )
    .await
    .expect("template");
    let template = fixtures::scalar(&db, "select max(id) from t_checklist_template")
        .await
        .expect("id");
    let bytes = match db.engine() {
        vectispire_storage::Engine::MySql => "x'504b030400ff'",
        vectispire_storage::Engine::Postgres => "'\\x504b030400ff'::bytea",
    };
    fixtures::execute(
        &db,
        &format!(
            "insert into t_checklist_template_version (template_id, ordinal, status, revision, source_sha256, source_size,
                    source_bytes, draft_authors, imported_at, imported_by)
             values ({template}, 1, 'DRAFT', 1, 'abc', 6, {bytes}, '[]', '2026-08-01 10:00:00', 'admin')"
        ),
    )
    .await
    .expect("version");
    // A project that filled the release checklist, then moved to ISO 27001 — **a template created
    // earlier**, so of a smaller id — and linked a profile to an account, as Java did: per project. V14's
    // own backfill (the project's highest template id) would leave the link on the template the project
    // left; the conversion must carry it to the one it is filling in.
    fixtures::execute(
        &db,
        "insert into t_checklist_template (slug, name, created_at, created_by) values ('release', 'Release', '2026-08-02 10:00:00', 'admin')",
    )
    .await
    .expect("a later template");
    let later_template = fixtures::scalar(&db, "select max(id) from t_checklist_template")
        .await
        .expect("id");
    fixtures::execute(
        &db,
        &format!(
            "insert into t_checklist_template_version (template_id, ordinal, status, revision, source_sha256, source_size,
                    source_bytes, draft_authors, imported_at, imported_by)
             values ({later_template}, 1, 'PUBLISHED', 1, 'def', 6, {bytes}, '[]', '2026-08-02 10:00:00', 'admin')"
        ),
    )
    .await
    .expect("its version");
    let version_of = |template: i64| {
        format!("(select id from t_checklist_template_version where template_id = {template})")
    };
    fixtures::execute(
        &db,
        "insert into t_solution (name, created_at) values ('Shop', '2026-08-01 10:00:00')",
    )
    .await
    .expect("solution");
    let mut projects = [0; 2];
    for (at, project) in ["storefront", "archive"].into_iter().enumerate() {
        fixtures::execute(
            &db,
            &format!(
                "insert into t_project (solution_id, name, created_at)
                 values ((select max(id) from t_solution), '{project}', '2026-08-01 10:00:00')"
            ),
        )
        .await
        .expect("project");
        projects[at] = fixtures::scalar(&db, "select max(id) from t_project")
            .await
            .expect("id");
    }
    let [contact_project, bare_project] = projects;
    for (revision, of, status, slot) in [
        (1, later_template, "superseded", "null"),
        (2, template, "draft", "1"),
    ] {
        fixtures::execute(
            &db,
            &format!(
                "insert into t_checklist (project_id, template_version_id, revision, status, edition, open_slot, author_id,
                        author, opened_at, opened_by)
                 values ({contact_project}, {}, {revision}, '{status}', 1, {slot}, {mfa_account}, 'carol',
                         '2026-08-0{revision} 11:00:00', 'carol')",
                version_of(of)
            ),
        )
        .await
        .expect("a revision");
    }
    // A link whose project has no checklist: Java's screens never made one, a deletion can leave one.
    for project in [contact_project, bare_project] {
        fixtures::execute(
            &db,
            &format!(
                "insert into t_checklist_contact (project_id, profile, account_id, linked_by, linked_at)
                 values ({project}, 'security', {mfa_account}, 'admin', '2026-08-03 09:00:00')"
            ),
        )
        .await
        .expect("a contact");
    }

    fixtures::execute(
        &db,
        "insert into t_outbox_message (id, message_type, payload, status, attempts, created_at)
         values ('0b5f9a0c-6a43-4f42-9a10-5d0a9f6f0001', 'notification.webhook', '{\"a\":1}', 'PENDING', 0, '2026-08-01 10:00:00')",
    )
    .await
    .expect("outbox");

    // A discovered repository with the branches its reading found (V103), and the one per-branch import V104
    // allowed: two targets linked to one forge repository.
    fixtures::execute(
        &db,
        &format!(
            "insert into t_forge_repository (connection_id, forge_id, full_path, namespace_path, personal, name, default_branch,
                    last_activity_at, http_url, first_seen_by, first_seen_at, last_seen_by, last_seen_at,
                    tracked_branches, branches_asked, branches_read_activity_at)
             values ('{FORGE_CONNECTION}', '42', 'acme/api', 'acme', false, 'api', 'main', '2026-07-30 08:00:00',
                     'https://git.example.org/acme/api.git', 1, '2026-08-01 10:00:00', 1, '2026-08-01 10:00:00',
                     'develop,main', 'develop,main,master', '2026-07-30 08:00:00')"
        ),
    )
    .await
    .expect("a discovered repository");
    let mut forge_targets = [0; 2];
    for (at, branch) in ["main", "develop"].into_iter().enumerate() {
        let target = fixtures::repository(&db, "https://git.example.org/acme/api.git", "acme/api")
            .await
            .expect("a target of acme/api");
        fixtures::execute(
            &db,
            &format!("update t_repository set branch = '{branch}' where id = {target}"),
        )
        .await
        .expect("its branch");
        fixtures::execute(
            &db,
            &format!(
                "insert into t_forge_import_link (repository_id, connection_id, forge_id, discovery_id, imported_at, imported_by)
                 values ({target}, '{FORGE_CONNECTION}', '42', 1, '2026-08-01 10:00:00', 'admin')"
            ),
        )
        .await
        .expect("its provenance");
        forge_targets[at] = target;
    }

    // **A row for every Rust migration that rewrites Java's rows** — the conversion applies them to copied
    // data, and a migration tried only on rows Rust wrote has never met what Java left: a severity Java
    // read leniently and stored as typed (V9), the switch Java had for Semgrep (V8), an exception still
    // waiting for its approver (V12). The sessions (V5), the settled exception and the standing rule
    // (V12), the checklists (V13), the contacts and the gate policies (V14) are above and in their own tests.
    for (fingerprint, severity) in [(SPELLED_HIGH, "High"), (SPELLED_CRITICAL, " critical")] {
        fixtures::backlog_issue(
            &db,
            &BacklogIssue {
                repository: Some(repository),
                container: None,
                fingerprint,
                kind: "vulnerability",
                severity: Some(severity),
                identifier: "CVE-2026-2",
                package_name: Some("zlib"),
                file_path: None,
                owasp_category: None,
                kev: false,
                direct: None,
                epss: None,
                triage_status: "under_review",
                state: "open",
                first_seen_at: now() - Duration::days(2),
                last_seen_at: now(),
                resolved_at: None,
            },
        )
        .await
        .expect("an issue as Java spelled its severity");
    }
    let waiting = fixtures::backlog_issue(
        &db,
        &BacklogIssue {
            repository: Some(repository),
            container: None,
            fingerprint: WAITING_EXCEPTION,
            kind: "vulnerability",
            severity: Some("medium"),
            identifier: "CVE-2026-3",
            package_name: Some("curl"),
            file_path: None,
            owasp_category: None,
            kev: false,
            direct: None,
            epss: None,
            triage_status: "pending_approval",
            state: "open",
            first_seen_at: now() - Duration::days(2),
            last_seen_at: now(),
            resolved_at: None,
        },
    )
    .await
    .expect("an exception waiting for its approver");
    fixtures::execute(
        &db,
        &format!(
            "update t_issue set triaged_by = 'carol', triaged_at = '2026-08-30 09:00:00',
                                triage_requested_status = 'will_not_fix' where id = {waiting}"
        ),
    )
    .await
    .expect("its request, as Java recorded it");
    fixtures::execute(
        &db,
        "insert into t_setting (`key`, value) values ('sast_enabled', 'false')",
    )
    .await
    .expect("Java's switch for Semgrep");

    let installed = java_schema::installed(&db).await.expect("a Java database");
    Installation {
        url: fixtures::database_url(url, name).expect("url"),
        db,
        api_key,
        session: token,
        ssh_key,
        mfa_account,
        issue,
        highest_account: mfa_account,
        version: installed.version,
        reopenings_since: installed.reopenings_recorded_since,
        forge_targets,
        triage_rule,
        contact: Contact {
            project: contact_project,
            template,
            left_template: later_template,
            bare_project,
        },
    }
}

/// What each Rust migration that rewrites Java's rows leaves of them — read from the table, the bytes
/// compared (`md5`): MySQL's collation would call `High` equal to `high` and prove nothing.
async fn assert_rewritten(source: &Installation, target: &Database) {
    let count = |sql: String| async move { fixtures::scalar(target, &sql).await.expect("count") };
    // V9: one spelling per severity, and V7's rank follows it — `High` no longer sorts after `unknown`.
    for (fingerprint, severity, rank) in
        [(SPELLED_HIGH, "high", 1), (SPELLED_CRITICAL, "critical", 0)]
    {
        assert_eq!(
            count(format!(
                "select count(*) from t_issue where fingerprint = '{fingerprint}'
                    and md5(severity) = md5('{severity}') and severity_rank = {rank}"
            ))
            .await,
            1,
            "{fingerprint} reads {severity}"
        );
    }
    // V8: Java's switch is gone; every other setting stays.
    assert_eq!(
        count("select count(*) from t_setting where t_setting.key = 'sast_enabled'".to_owned())
            .await,
        0
    );
    // V12: an exception still waiting names its requester from Java's `triaged_by`, and is approved by nobody.
    assert_eq!(
        count(format!(
            "select count(*) from t_issue where fingerprint = '{WAITING_EXCEPTION}'
                and triage_status = 'pending_approval' and triage_requested_by = 'carol'
                and triage_requested_at is not null and triage_approval is null and triage_approved_by is null"
        ))
        .await,
        1
    );
    // V12: the rule Java activated keeps its approver, and its approval is called legacy.
    assert_eq!(
        count(format!(
            "select count(*) from t_triage_rule where id = {} and approval = 'legacy' and approved_by = 'admin'",
            source.triage_rule
        ))
        .await,
        1
    );
    // V13: each revision takes the template of its version — two revisions, two templates.
    assert_eq!(
        count(format!(
            "select count(*) from t_checklist c join t_checklist_template_version v on v.id = c.template_version_id
              where c.project_id = {} and c.template_id = v.template_id",
            source.contact.project
        ))
        .await,
        2
    );
    assert_eq!(
        count(format!(
            "select count(distinct template_id) from t_checklist where project_id = {}",
            source.contact.project
        ))
        .await,
        2
    );
}

/// An empty database on the server `url` names, and its URL.
pub async fn empty_target(url: &str, name: &str) -> (Database, String) {
    let db = fixtures::fresh_database(url, name)
        .await
        .expect("an empty database");
    (db, fixtures::database_url(url, name).expect("url"))
}

/// `vectispire migrate --from <from> --to <to>`, its log kept — each URL's user and password handed over as
/// the command reads them, in `VECTISPIRE_MIGRATE_<FROM|TO>_USER` and `…_PASSWORD`: it refuses them on the
/// command line.
pub async fn convert(from: &str, to: &str) -> (Result<Summary, MigrationError>, Vec<String>) {
    convert_with(from, to, Options::default()).await
}

/// [`convert`], with what the command line accepted.
pub async fn convert_with(
    from: &str,
    to: &str,
    options: Options,
) -> (Result<Summary, MigrationError>, Vec<String>) {
    convert_keyed(from, to, options, vec![key()].into()).await
}

/// [`convert_with`], under the keys given — none, or not the Java control plane's.
pub async fn convert_keyed(
    from: &str,
    to: &str,
    options: Options,
    keys: vectispire_server::kms::Kms,
) -> (Result<Summary, MigrationError>, Vec<String>) {
    let (from, from_user, from_password) = credentials_apart(from);
    let (to, to_user, to_password) = credentials_apart(to);
    let environment = |name: &str| match name {
        "VECTISPIRE_MIGRATE_FROM_USER" => from_user.clone(),
        "VECTISPIRE_MIGRATE_FROM_PASSWORD" => from_password.clone(),
        "VECTISPIRE_MIGRATE_TO_USER" => to_user.clone(),
        "VECTISPIRE_MIGRATE_TO_PASSWORD" => to_password.clone(),
        _ => None,
    };
    let from = Endpoint::parse(&from, Side::From, &environment).expect("source URL");
    let to = Endpoint::parse(&to, Side::To, &environment).expect("target URL");
    let mut lines = Vec::new();
    let mut log = |line: &str| lines.push(line.to_owned());
    let outcome = migration::run(&from, &to, keys, options, &mut log).await;
    (outcome, lines)
}

/// A test server's URL without its user and password, and the two, decoded.
fn credentials_apart(url: &str) -> (String, Option<String>, Option<String>) {
    let mut parsed = reqwest::Url::parse(url).expect("a database URL");
    let decoded = |value: &str| {
        reqwest::Url::parse(&format!("http://x/?v={value}"))
            .ok()
            .and_then(|u| u.query_pairs().next().map(|(_, v)| v.into_owned()))
    };
    let user = Some(parsed.username())
        .filter(|u| !u.is_empty())
        .and_then(decoded);
    let password = parsed.password().and_then(decoded);
    parsed.set_username("").expect("no user");
    parsed.set_password(None).expect("no password");
    (parsed.to_string(), user, password)
}

/// Every promise of the switch, on the converted database: a person signs in with the same password, a
/// pipeline's key authenticates, an issue keeps its triage, the audit chain verifies, a sealed credential
/// opens, the next account takes a new number, a start applies nothing.
pub async fn assert_converted(source: &Installation, target: &Database) {
    let app = App::on(target);
    // The administrator's Java session is carried, given an id of its own (V5) and no second factor: it
    // stands, but only to enrol one — a Java session never recorded what its sign-in proved.
    let carried = app
        .as_admin(Method::GET, "/api/v1/auth/me", &source.session, None)
        .await;
    assert_eq!(carried.status, StatusCode::OK, "{}", carried.body);
    assert_eq!(
        carried.body["secondFactorRequired"], true,
        "{}",
        carried.body
    );
    let refused = app
        .as_admin(Method::GET, "/api/v1/users", &source.session, None)
        .await;
    assert_eq!(
        (refused.status, refused.body["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("second-factor-required")),
        "{}",
        refused.body
    );
    assert_eq!(
        fixtures::scalar(
            target,
            "select count(*) from t_session where public_id is null or second_factor = true"
        )
        .await
        .expect("sessions"),
        0
    );
    let token = app.token("admin").await;

    // Java's contact is read where Java read it: on the template of the project's latest revision — not
    // on the greater id, where V14 alone leaves it and no screen finds it.
    let contact = source.contact;
    assert!(contact.left_template > contact.template, "{contact:?}");
    assert_eq!(
        vectispire_storage::checklists::contacts(target, contact.project, contact.template)
            .await
            .expect("contacts"),
        vec![("security".to_owned(), source.mfa_account)],
        "the link follows the project's current checklist"
    );
    assert_eq!(
        vectispire_storage::checklists::contacts(target, contact.project, contact.left_template)
            .await
            .expect("contacts"),
        Vec::new(),
        "and is not left on the template the project moved away from"
    );
    // The link of a project without a checklist is kept, unattached, and the log names it.
    assert_eq!(
        fixtures::scalar(
            target,
            &format!(
                "select count(*) from t_checklist_contact where project_id = {} and template_id is null",
                contact.bare_project
            )
        )
        .await
        .expect("kept"),
        1
    );

    assert_rewritten(source, target).await;

    let pipeline = app
        .call(
            Method::GET,
            "/api/v1/containers",
            Some(("x-api-key", &source.api_key)),
            None,
        )
        .await;
    assert_eq!(
        pipeline.status,
        StatusCode::OK,
        "the pipeline's key: {}",
        pipeline.body
    );

    let issue = app
        .as_admin(
            Method::GET,
            &format!("/api/v1/issues/{}", source.issue),
            &token,
            None,
        )
        .await;
    assert_eq!(issue.status, StatusCode::OK, "{}", issue.body);
    assert_eq!(issue.body["triageStatus"], "not_affected", "{}", issue.body);
    // Java's acceptance arrives kept and marked legacy: no approver invented, never read as four-eyes.
    assert_eq!(issue.body["triageApproval"], "legacy", "{}", issue.body);
    assert_eq!(
        issue.body["triageApprovedBy"],
        Value::Null,
        "{}",
        issue.body
    );
    assert_eq!(
        issue.body["triageJustification"],
        "vulnerable_code_not_in_execute_path"
    );
    assert_eq!(issue.body["fingerprint"], "f1d0c0ffee", "{}", issue.body);
    assert_eq!(
        fixtures::scalar(
            target,
            &format!(
                "select count(*) from t_issue_triage_event where issue_id = {} and to_status = 'not_affected'",
                source.issue
            )
        )
        .await
        .expect("events"),
        1
    );

    // The standing rule, field for field, the issue's key onto it and the history entry naming it.
    assert_eq!(
        issue.body["triageRuleId"], source.triage_rule,
        "{}",
        issue.body
    );
    let rule = app
        .as_admin(
            Method::GET,
            &format!("/api/v1/triage-rules/{}", source.triage_rule),
            &token,
            None,
        )
        .await;
    assert_eq!(rule.status, StatusCode::OK, "{}", rule.body);
    for (field, expected) in [
        ("state", json!("active")),
        ("findingType", json!("vulnerability")),
        ("identifier", json!("CVE-2026-1")),
        ("pathGlob", json!("lib/**")),
        ("tool", Value::Null),
        ("projectId", Value::Null),
        ("status", json!("not_affected")),
        ("justification", json!("component_not_present")),
        ("comment", json!("Shaded out.")),
        ("expiresAt", json!("2027-01-15T00:00:00Z")),
        ("proposedBy", json!("carol")),
        ("proposedAt", json!("2026-08-01T09:00:00Z")),
        ("approvedBy", json!("admin")),
        ("approvedAt", json!("2026-08-02T10:30:00Z")),
        ("endedBy", Value::Null),
    ] {
        assert_eq!(rule.body[field], expected, "{field}: {}", rule.body);
    }
    assert!(rule.body["repositoryId"].is_i64(), "{}", rule.body);
    assert_eq!(
        fixtures::scalar(
            target,
            &format!(
                "select count(*) from t_issue_triage_event where issue_id = {} and origin = 'rule' and rule_id = {}",
                source.issue, source.triage_rule
            )
        )
        .await
        .expect("the entry naming it"),
        1
    );

    let chain = app
        .as_admin(Method::GET, "/api/v1/audit-log/verify", &token, None)
        .await;
    assert_eq!(chain.status, StatusCode::OK, "{}", chain.body);
    assert_eq!(chain.body["intact"], true, "{}", chain.body);
    assert!(
        chain.body["verified"].as_u64().unwrap_or(0) >= 4,
        "the sign-in, the key, the SSH key and the triage are chained: {}",
        chain.body
    );

    let keys = app
        .as_admin(Method::GET, "/api/v1/ssh-keys", &token, None)
        .await;
    assert_eq!(keys.body[0]["id"], source.ssh_key.as_str(), "{}", keys.body);
    assert_eq!(keys.body[0]["encryptionState"], "current", "{}", keys.body);
    // Java's HTTPS token arrived as Java sealed it: it opens for its row alone, and waits for
    // `reseal-secrets --bind-git-token-hosts`.
    let token: Vec<String> = fixtures::texts(
        target,
        &format!("select token from t_git_token where id = '{GIT_TOKEN}'"),
    )
    .await
    .expect("read");
    assert_eq!(
        open(
            &key(),
            &token[0],
            &Context::git_token_without_host(GIT_TOKEN)
        )
        .expect("the token opens for the place Java gave it")
        .expose(),
        "glpat-java"
    );
    let factor = mfa::factor(target, vectispire_kernel::ids::UserId(source.mfa_account))
        .await
        .expect("read")
        .expect("enrolled");
    let opened = open(
        &key(),
        factor.secret.as_deref().expect("sealed"),
        &Context::totp_secret(source.mfa_account),
    )
    .expect("the second factor's secret opens");
    assert_eq!(opened.expose(), TOTP_SECRET);

    assert_eq!(
        fixtures::scalar(
            target,
            "select count(*) from t_checklist_template_version where source_sha256 = 'abc' and length(source_bytes) = 6"
        )
        .await
        .expect("bytes"),
        1
    );
    assert_eq!(
        fixtures::scalar(target, "select count(*) from t_outbox_message")
            .await
            .expect("outbox"),
        1
    );

    // The branches a discovery read, and the one target per branch, as Rust reads them.
    let connection = uuid::Uuid::parse_str(FORGE_CONNECTION).expect("uuid");
    let discovered = vectispire_storage::forges::listed_by(target, connection, 1)
        .await
        .expect("the snapshot");
    assert_eq!(discovered.len(), 1);
    assert_eq!(
        discovered[0].tracked_branches,
        Some(vec!["develop".to_owned(), "main".to_owned()])
    );
    assert_eq!(
        discovered[0].branches_asked.as_deref(),
        Some("develop,main,master")
    );
    assert_eq!(
        discovered[0].branches_read_activity_at,
        Instant::utc(2026, 7, 30, 8, 0, 0)
    );
    let links = vectispire_storage::forges::import_links(target, connection)
        .await
        .expect("the links");
    assert_eq!(links.get("42"), Some(&source.forge_targets.to_vec()));
    let scanned = vectispire_storage::forges::target_branches(target, &source.forge_targets)
        .await
        .expect("their branches");
    assert_eq!(
        scanned.get(&source.forge_targets[1]),
        Some(&Some("develop".to_owned()))
    );

    // The next account takes a number after the copied ones.
    let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
    let next = users::insert(target, "dave", None, Role::User, &hash, false, now())
        .await
        .expect("a new account");
    assert!(next > source.highest_account, "{next}");

    assert_eq!(
        owasp::reopenings_recorded_since(target)
            .await
            .expect("read"),
        source.reopenings_since,
        "since when reopenings are recorded, carried from Flyway's history"
    );
    assert!(
        migrate::migrate(target)
            .await
            .expect("a start opens it")
            .applied
            .is_empty()
    );
}
