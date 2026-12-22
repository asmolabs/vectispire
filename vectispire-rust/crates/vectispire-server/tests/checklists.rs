//! Checklists against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL) — Java's
//! `ChecklistTemplatesRoutesTest` and `ProjectChecklistsRoutesTest` carried: the templates' import, layout,
//! evidence, rules, publication under four-eyes, derivation and retirement; a project's checklist opened,
//! answered, proven, submitted, returned, its sign-off refused where Java refuses it, then signed off with its
//! document rendered, signed and stored — served unsigned before, as stored after; the whole-project guard.
//! Fails without the URL.
//!
//! The workbooks are the JVM's (`parity/Checklists.java`): the same bytes `Workbook.read` measured.

#![expect(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::Instant;
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures;
use vectispire_storage::{Database, users};

mod common;
mod fake_smtp;

#[rustfmt::skip]
mod jvm {
    pub(super) const WORKBOOK_BASE64: &str = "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";
    pub(super) const SHARED_WORKBOOK_BASE64: &str = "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";
}

const PASSWORD: &str = "a long enough passphrase";
const XLSX: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

fn now() -> Instant {
    Instant::utc(2026, 10, 1, 10, 0, 0).expect("instant")
}

fn book(encoded: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .expect("base64")
}

struct Reply {
    status: StatusCode,
    body: Value,
    headers: axum::http::HeaderMap,
    bytes: Vec<u8>,
}

impl Reply {
    fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or("")
    }

    fn detail(&self) -> &str {
        self.body["detail"].as_str().unwrap_or("")
    }
}

struct App {
    router: Router,
    state: AppState,
    db: Database,
    /// An administrator: governance writer, approver.
    lead: String,
    lead_id: i64,
    /// A second administrator.
    other: String,
    /// A CISO: governance writer, approver.
    ciso: String,
    /// A plain user: causes effects, approves nothing, writes no governance.
    user: String,
    auditor: String,
}

impl App {
    async fn new(name: &str) -> Self {
        Self::with_mail(name, None).await
    }

    /// The application with a mail relay, for the weekly reminders.
    async fn with_mail(name: &str, relay: Option<vectispire_server::mail::Relay>) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_checklists_{name}"))
            .await
            .expect("a fresh database");
        // An ENCRYPTION_KEY: the sign-off signs its document with the generated signing key, kept sealed.
        let key = {
            use base64::Engine as _;
            vectispire_crypto::EncryptionKey::derive(
                &base64::engine::general_purpose::STANDARD.encode([1_u8; 32]),
            )
            .expect("key")
        };
        let state = AppState::builder(db.clone(), Clock::fixed(now()), vec![key])
            .mail(relay)
            .build()
            .expect("state");
        let router = router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        let lead_id = users::insert(&db, "lead", None, Role::Admin, &hash, false, now())
            .await
            .expect("lead");
        for (account, role) in [
            ("other", Role::Admin),
            ("ciso", Role::Ciso),
            ("user", Role::User),
            ("auditor", Role::Auditor),
        ] {
            users::insert(&db, account, None, role, &hash, false, now())
                .await
                .expect("account");
        }
        let mut app = Self {
            router,
            state,
            db,
            lead: String::new(),
            lead_id,
            other: String::new(),
            ciso: String::new(),
            user: String::new(),
            auditor: String::new(),
        };
        app.lead = app.login("lead").await;
        app.other = app.login("other").await;
        app.ciso = app.login("ciso").await;
        app.user = app.login("user").await;
        app.auditor = app.login("auditor").await;
        app
    }

    async fn login(&self, name: &str) -> String {
        let reply = self
            .send(
                Method::POST,
                "/api/v1/auth/login",
                None,
                Some((
                    "application/json",
                    json!({"username": name, "password": PASSWORD})
                        .to_string()
                        .into_bytes(),
                )),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        reply.body["token"].as_str().expect("token").to_owned()
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<(&str, Vec<u8>)>,
    ) -> Reply {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = match body {
            Some((kind, bytes)) => request
                .header(header::CONTENT_TYPE, kind)
                .body(Body::from(bytes)),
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
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec();
        Reply {
            status,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            headers,
            bytes,
        }
    }

    async fn call(&self, method: Method, path: &str, token: &str, body: Option<Value>) -> Reply {
        self.send(
            method,
            path,
            Some(token),
            body.map(|b| ("application/json", b.to_string().into_bytes())),
        )
        .await
    }

    async fn import(&self, slug: &str, token: &str, workbook: &[u8]) -> Reply {
        self.send(
            Method::POST,
            &format!("/api/v1/checklist-templates/{slug}/versions?name=Release%20checklist"),
            Some(token),
            Some((XLSX, workbook.to_vec())),
        )
        .await
    }

    /// The JVM's proposal confirmed with its answer words.
    fn layout() -> Value {
        json!({
            "sheet": "Checklist",
            "columns": {"domain": "A", "objective": "B", "control": "C", "contact": "D", "kpi": "E", "answer": "F", "comment": "G"},
            "firstItemRow": 7,
            "lastItemRow": 11,
            "header": {"date": {"label": "A2", "value": "B2"}, "product": {"label": "A3", "value": "B3"}},
            "answers": {"yes": "Done", "no": "Not done"}
        })
    }

    async fn version(&self, slug: &str, ordinal: i64) -> Value {
        let reply = self
            .call(
                Method::GET,
                &format!("/api/v1/checklist-templates/{slug}/versions/{ordinal}"),
                &self.auditor,
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body
    }

    /// A published version 1 of `slug`, its layout confirmed by the lead and published by the CISO.
    async fn published(&self, slug: &str) -> Value {
        let imported = self
            .import(slug, &self.lead, &book(jvm::WORKBOOK_BASE64))
            .await;
        assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.body);
        let confirmed = self
            .call(
                Method::PUT,
                &format!("/api/v1/checklist-templates/{slug}/versions/1/layout?revision=1"),
                &self.lead,
                Some(Self::layout()),
            )
            .await;
        assert_eq!(confirmed.status, StatusCode::OK, "{}", confirmed.body);
        let published = self
            .call(
                Method::POST,
                &format!("/api/v1/checklist-templates/{slug}/versions/1/publish"),
                &self.ciso,
                Some(json!({"revision": 2})),
            )
            .await;
        assert_eq!(published.status, StatusCode::OK, "{}", published.body);
        published.body
    }

    async fn audited(&self, operation: &str) -> i64 {
        fixtures::scalar(
            &self.db,
            &format!("select count(*) from t_audit_log where operation_type = '{operation}'"),
        )
        .await
        .expect("count")
    }
}

#[tokio::test]
async fn a_template_is_imported_confirmed_bound_and_published_by_somebody_else() {
    let app = App::new("templates").await;
    let workbook = book(jvm::WORKBOOK_BASE64);

    // Who may: anonymous 401, a writer who writes no governance 403, the auditor reads.
    let anonymous = app
        .send(Method::GET, "/api/v1/checklist-templates", None, None)
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        app.import("release", &app.user, &workbook).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.import("release", &app.auditor, &workbook).await.status,
        StatusCode::FORBIDDEN
    );
    let listed = app
        .call(
            Method::GET,
            "/api/v1/checklist-templates",
            &app.auditor,
            None,
        )
        .await;
    assert_eq!(
        (listed.status, listed.body.clone()),
        (StatusCode::OK, json!([]))
    );

    // Refused at the edge.
    let slug = app.import("Release!", &app.lead, &workbook).await;
    assert_eq!(slug.status, StatusCode::BAD_REQUEST);
    assert!(
        slug.detail().contains("lowercase letters"),
        "{}",
        slug.detail()
    );
    let not_a_zip = app.import("release", &app.lead, b"<xml/>").await;
    assert_eq!(
        (not_a_zip.status, not_a_zip.detail()),
        (
            StatusCode::BAD_REQUEST,
            "The file is not an .xlsx workbook."
        )
    );
    let typed = app
        .send(
            Method::POST,
            "/api/v1/checklist-templates/release/versions",
            Some(&app.lead),
            Some(("text/csv", workbook.clone())),
        )
        .await;
    assert_eq!(typed.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Imported as a draft; one draft at a time.
    let imported = app.import("release", &app.lead, &workbook).await;
    assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.body);
    assert_eq!(imported.body["version"]["status"], "draft");
    assert_eq!(imported.body["version"]["ordinal"], 1);
    assert_eq!(imported.body["templateName"], "Release checklist");
    assert_eq!(imported.body["items"], json!([]));
    let again = app.import("release", &app.lead, &workbook).await;
    assert_eq!(
        (again.status, again.code()),
        (StatusCode::CONFLICT, "checklist-template-has-draft")
    );
    assert_eq!(app.audited("CHECKLIST_TEMPLATE_IMPORTED").await, 1);

    // The preview proposes the JVM's layout.
    let preview = app
        .call(
            Method::GET,
            "/api/v1/checklist-templates/release/versions/1/preview",
            &app.auditor,
            None,
        )
        .await;
    assert_eq!(preview.status, StatusCode::OK, "{}", preview.body);
    assert_eq!(preview.body["proposal"]["firstItemRow"], 7);
    assert_eq!(
        preview.body["proposal"]["answerValues"],
        json!(["Done", "Not done"])
    );
    assert_eq!(
        preview.body["sheets"],
        json!(["Instructions", "Checklist", "Values"])
    );

    // The layout names the revision read: absent 400, stale 409, current 200 with the items read.
    let path = "/api/v1/checklist-templates/release/versions/1/layout";
    let unread = app
        .call(Method::PUT, path, &app.lead, Some(App::layout()))
        .await;
    assert_eq!(unread.status, StatusCode::BAD_REQUEST);
    let stale = app
        .call(
            Method::PUT,
            &format!("{path}?revision=7"),
            &app.lead,
            Some(App::layout()),
        )
        .await;
    assert_eq!(
        (stale.status, stale.code()),
        (StatusCode::CONFLICT, "checklist-template-changed")
    );
    let mut bad = App::layout();
    bad["columns"]["kpi"] = json!("F");
    let twice = app
        .call(
            Method::PUT,
            &format!("{path}?revision=1"),
            &app.lead,
            Some(bad),
        )
        .await;
    assert_eq!(
        (twice.status, twice.detail()),
        (
            StatusCode::BAD_REQUEST,
            "The kpi and the answer are both column F."
        )
    );
    let confirmed = app
        .call(
            Method::PUT,
            &format!("{path}?revision=1"),
            &app.lead,
            Some(App::layout()),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{}", confirmed.body);
    let items = confirmed.body["items"].as_array().expect("items").clone();
    assert_eq!(items.len(), 5);
    assert_eq!(
        items[0]["itemKey"],
        "text:6fdeb390bf9766a51308a9ab57b1f281403cfbefc11149ff7189176961613719"
    );
    assert_eq!(items[2]["control"], "Idle sessions close after 15 minutes.");
    assert_eq!(confirmed.body["version"]["revision"], 2);

    // Evidence and rules, by line key; refusals in the domain's words (the JVM's, for a rule).
    let key = items[0]["itemKey"].as_str().expect("key").to_owned();
    let evidence = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/release/versions/1/evidence?revision=2",
            &app.lead,
            Some(json!({"items": [{"itemKey": key, "evidenceKind": "file", "evidenceValidityMonths": 12}]})),
        )
        .await;
    assert_eq!(evidence.status, StatusCode::OK, "{}", evidence.body);
    assert_eq!(evidence.body["items"][0]["evidenceKind"], "file");
    assert_ne!(
        evidence.body["items"][0]["contentDigest"],
        items[0]["contentDigest"]
    );
    let unknown = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/release/versions/1/rules?revision=3",
            &app.lead,
            Some(json!({"items": [{"itemKey": "text:nope", "rule": null}]})),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    let refused = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/release/versions/1/rules?revision=3",
            &app.lead,
            Some(json!({"items": [{"itemKey": key, "rule": {"kind": "dependency_analysis", "maxAgeDays": 0, "requireSchedule": true}}]})),
        )
        .await;
    assert_eq!(
        (refused.status, refused.detail()),
        (
            StatusCode::BAD_REQUEST,
            "maxAgeDays is between 1 and 366; 0 is not."
        )
    );

    // Four-eyes (on by default): an author does not publish; the CISO, who wrote nothing, does.
    let own = app
        .call(
            Method::POST,
            "/api/v1/checklist-templates/release/versions/1/publish",
            &app.lead,
            Some(json!({"revision": 3})),
        )
        .await;
    assert_eq!(
        (own.status, own.code()),
        (StatusCode::CONFLICT, "checklist-four-eyes"),
        "{}",
        own.body
    );
    let unreviewed = app
        .call(
            Method::POST,
            "/api/v1/checklist-templates/release/versions/1/publish",
            &app.ciso,
            Some(json!({})),
        )
        .await;
    assert_eq!(unreviewed.status, StatusCode::BAD_REQUEST);
    let published = app
        .call(
            Method::POST,
            "/api/v1/checklist-templates/release/versions/1/publish",
            &app.ciso,
            Some(json!({"revision": 3})),
        )
        .await;
    assert_eq!(published.status, StatusCode::OK, "{}", published.body);
    assert_eq!(published.body["version"]["status"], "published");
    let edited = app
        .call(
            Method::PUT,
            &format!("{path}?revision=4"),
            &app.lead,
            Some(App::layout()),
        )
        .await;
    assert_eq!(
        (edited.status, edited.code()),
        (StatusCode::CONFLICT, "checklist-template-not-draft")
    );

    // Derived without a file; the draft is set aside by anybody who writes templates.
    let derived = app
        .call(
            Method::POST,
            "/api/v1/checklist-templates/release/versions/1/derive",
            &app.lead,
            None,
        )
        .await;
    assert_eq!(derived.status, StatusCode::CREATED, "{}", derived.body);
    assert_eq!(derived.body["version"]["ordinal"], 2);
    assert_eq!(derived.body["version"]["derivedFromOrdinal"], 1);
    assert_eq!(derived.body["items"].as_array().map(Vec::len), Some(5));
    let set_aside = app
        .call(
            Method::POST,
            "/api/v1/checklist-templates/release/versions/2/retire",
            &app.lead,
            None,
        )
        .await;
    assert_eq!(set_aside.status, StatusCode::OK, "{}", set_aside.body);
    assert_eq!(set_aside.body["version"]["status"], "retired");
    let retired_twice = app
        .call(
            Method::POST,
            "/api/v1/checklist-templates/release/versions/2/retire",
            &app.lead,
            None,
        )
        .await;
    assert_eq!(
        (retired_twice.status, retired_twice.code()),
        (StatusCode::CONFLICT, "checklist-template-retired")
    );
    // Retiring the published version is a publication's act: not by an author.
    let own_retire = app
        .call(
            Method::POST,
            "/api/v1/checklist-templates/release/versions/1/retire",
            &app.lead,
            None,
        )
        .await;
    assert_eq!(
        (own_retire.status, own_retire.code()),
        (StatusCode::CONFLICT, "checklist-four-eyes")
    );
    for operation in [
        "CHECKLIST_TEMPLATE_LAYOUT_CONFIRMED",
        "CHECKLIST_TEMPLATE_EVIDENCE_SET",
        "CHECKLIST_TEMPLATE_PUBLISHED",
        "CHECKLIST_TEMPLATE_DERIVED",
        "CHECKLIST_TEMPLATE_RETIRED",
    ] {
        assert_eq!(app.audited(operation).await, 1, "{operation}");
    }
}

#[tokio::test]
async fn a_publisher_an_author_administered_is_not_independent_and_a_shared_formula_is_refused() {
    let app = App::new("publication").await;
    let imported = app
        .import("shared", &app.lead, &book(jvm::SHARED_WORKBOOK_BASE64))
        .await;
    assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.body);
    let confirmed = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/shared/versions/1/layout?revision=1",
            &app.lead,
            Some(App::layout()),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{}", confirmed.body);

    // The lead administered the CISO's account within the window: the CISO may not publish what the lead
    // wrote.
    let ciso: i64 = fixtures::scalar(&app.db, "select id from t_user where username = 'ciso'")
        .await
        .expect("id");
    fixtures::account_gesture(&app.db, ciso, app.lead_id, "role_changed", now())
        .await
        .expect("gesture");
    let dependent = app
        .call(
            Method::POST,
            "/api/v1/checklist-templates/shared/versions/1/publish",
            &app.ciso,
            Some(json!({"revision": 2})),
        )
        .await;
    assert_eq!(
        (dependent.status, dependent.code()),
        (StatusCode::CONFLICT, "approver-not-independent"),
        "{}",
        dependent.body
    );
    assert_eq!(dependent.body["gesture"], "role_changed");

    // Another administrator may — and the trial finds the formula a sign-off would write over.
    let unrenderable = app
        .call(
            Method::POST,
            "/api/v1/checklist-templates/shared/versions/1/publish",
            &app.other,
            Some(json!({"revision": 2})),
        )
        .await;
    assert_eq!(
        (unrenderable.status, unrenderable.code()),
        (StatusCode::CONFLICT, "checklist-template-unrenderable")
    );
    assert_eq!(
        unrenderable.body["cells"],
        json!([{"cell": "F7", "kind": "shared", "range": "F7:F8"}])
    );
    assert_eq!(app.version("shared", 1).await["version"]["status"], "draft");
}

#[tokio::test]
async fn a_project_checklist_is_opened_answered_proven_submitted_returned_and_signed_off_with_its_document()
 {
    let app = App::new("lifecycle").await;
    app.published("release").await;
    let project = fixtures::project(&app.db, "Ledger", now())
        .await
        .expect("project");
    let first = fixtures::repository(&app.db, "https://git.example/ledger.git", "ledger")
        .await
        .expect("repo");
    let second = fixtures::repository(&app.db, "https://git.example/ledger-ui.git", "ledger-ui")
        .await
        .expect("repo");
    fixtures::file_in_project(&app.db, true, first, project)
        .await
        .expect("filed");
    fixtures::file_in_project(&app.db, true, second, project)
        .await
        .expect("filed");
    let base = format!("/api/v1/projects/{project}/checklists");

    // The whole project, or nothing: a user granted one of its two repositories is told it does not exist.
    vectispire_storage::settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("partitioned");
    let user: i64 = fixtures::scalar(&app.db, "select id from t_user where username = 'user'")
        .await
        .expect("id");
    fixtures::grant(&app.db, Some(user), None, "repository", first)
        .await
        .expect("grant");
    let partial = app.call(Method::GET, &base, &app.user, None).await;
    assert_eq!(
        (partial.status, partial.detail()),
        (StatusCode::NOT_FOUND, "Project not found.")
    );
    let missing = app
        .call(
            Method::GET,
            "/api/v1/projects/999999/checklists",
            &app.lead,
            None,
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    fixtures::grant(&app.db, Some(user), None, "repository", second)
        .await
        .expect("grant");
    assert_eq!(
        app.call(Method::GET, &base, &app.user, None).await.status,
        StatusCode::OK
    );
    assert_eq!(
        app.call(Method::GET, &base, &app.auditor, None)
            .await
            .status,
        StatusCode::OK
    );

    // The auditor reads and writes nothing.
    let opening = json!({"template": "release", "version": 1});
    let auditor = app
        .call(Method::POST, &base, &app.auditor, Some(opening.clone()))
        .await;
    assert_eq!(auditor.status, StatusCode::FORBIDDEN);
    let offered = app
        .call(Method::GET, &format!("{base}/offered"), &app.user, None)
        .await;
    assert_eq!(
        offered.body[0]["templateSlug"], "release",
        "{}",
        offered.body
    );
    let opened = app
        .call(Method::POST, &base, &app.user, Some(opening.clone()))
        .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    // A checklist is the plain account's one write: the same account, on the same estate, decides nothing
    // about a finding and opens no ticket — refused on its role, before any issue is read.
    for (path, body) in [
        ("/api/v1/issues/1/triage", json!({"status": "affected"})),
        (
            "/api/v1/issues/triage",
            json!({"ids": [1], "status": "affected"}),
        ),
        ("/api/v1/issues/1/tickets", json!({})),
    ] {
        let refused = app.call(Method::POST, path, &app.user, Some(body)).await;
        assert_eq!(
            refused.status,
            StatusCode::FORBIDDEN,
            "{path}: {}",
            refused.body
        );
    }
    assert_eq!(opened.body["checklist"]["revision"], 1);
    assert_eq!(opened.body["checklist"]["status"], "draft");
    assert_eq!(opened.body["readyToSubmit"], false);
    let lines = opened.body["lines"].as_array().expect("lines").clone();
    assert_eq!(lines.len(), 5);
    let again = app
        .call(Method::POST, &base, &app.user, Some(opening))
        .await;
    assert_eq!(
        (again.status, again.code()),
        (StatusCode::CONFLICT, "checklist-changed")
    );

    let line = |i: usize| lines[i]["itemId"].as_i64().expect("item id");
    let answer = |i: usize| format!("{base}/1/items/{}/answers", line(i));

    // Answers: the edition is required; a "no" needs its comment; a line written since is refused, another
    // line is not.
    let unread = app
        .call(
            Method::POST,
            &answer(0),
            &app.user,
            Some(json!({"value": "yes"})),
        )
        .await;
    assert_eq!(unread.status, StatusCode::BAD_REQUEST);
    let bare_no = app
        .call(
            Method::POST,
            &answer(0),
            &app.user,
            Some(json!({"value": "no", "edition": 1})),
        )
        .await;
    assert_eq!(bare_no.status, StatusCode::BAD_REQUEST);
    assert!(
        bare_no.detail().starts_with("A \"no\" needs a comment"),
        "{}",
        bare_no.detail()
    );
    let na = app
        .call(
            Method::POST,
            &answer(0),
            &app.user,
            Some(json!({"value": "not_applicable", "comment": "x", "edition": 1})),
        )
        .await;
    assert_eq!(
        na.detail(),
        "This version of the template does not offer \"not applicable\"."
    );
    let yes = app
        .call(
            Method::POST,
            &answer(0),
            &app.user,
            Some(json!({"value": "yes", "edition": 1})),
        )
        .await;
    assert_eq!(yes.status, StatusCode::CREATED, "{}", yes.body);
    assert_eq!(yes.body["checklist"]["edition"], 2);
    let stale_line = app
        .call(
            Method::POST,
            &answer(0),
            &app.lead,
            Some(json!({"value": "yes", "edition": 1})),
        )
        .await;
    assert_eq!(
        (stale_line.status, stale_line.code()),
        (StatusCode::CONFLICT, "checklist-line-changed")
    );
    let other_line = app
        .call(
            Method::POST,
            &answer(1),
            &app.lead,
            Some(json!({"value": "no", "comment": "Two shared accounts left.", "edition": 1})),
        )
        .await;
    assert_eq!(
        other_line.status,
        StatusCode::CREATED,
        "{}",
        other_line.body
    );
    let resting = app
        .call(
            Method::POST,
            &answer(2),
            &app.user,
            Some(json!({"value": "yes", "measurementDigest": "abc", "edition": 3})),
        )
        .await;
    assert_eq!(resting.status, StatusCode::BAD_REQUEST, "{}", resting.body);

    // Proofs: a link, a file served back only as an attachment, a withdrawal once.
    let link = app
        .call(
            Method::POST,
            &format!("{base}/1/items/{}/evidence/links", line(2)),
            &app.user,
            Some(json!({"link": "https://wiki.example/sessions", "performedOn": "2026-09-30", "edition": 3})),
        )
        .await;
    assert_eq!(link.status, StatusCode::CREATED, "{}", link.body);
    let script = app
        .call(
            Method::POST,
            &format!("{base}/1/items/{}/evidence/links", line(2)),
            &app.user,
            Some(json!({"link": "javascript:alert(1)", "performedOn": "2026-09-30", "edition": 4})),
        )
        .await;
    assert_eq!(script.status, StatusCode::BAD_REQUEST);
    let future = app
        .call(
            Method::POST,
            &format!("{base}/1/items/{}/evidence/links", line(2)),
            &app.user,
            Some(json!({"link": "https://wiki.example/x", "performedOn": "2026-10-02", "edition": 4})),
        )
        .await;
    assert_eq!(future.status, StatusCode::BAD_REQUEST);
    let file = app
        .send(
            Method::POST,
            &format!("{base}/1/items/{}/evidence/files?name=../pentest.html&performedOn=2026-09-29&edition=4", line(3)),
            Some(&app.user),
            Some(("text/html", b"<script>alert(1)</script>".to_vec())),
        )
        .await;
    assert_eq!(file.status, StatusCode::CREATED, "{}", file.body);
    let proof = file.body["lines"][3]["evidence"][0].clone();
    assert_eq!(proof["fileName"], "pentest.html");
    assert_eq!(proof["mediaType"], "text/html");
    let download = app
        .send(
            Method::GET,
            &format!("{base}/1/evidence/{}/file", proof["id"]),
            Some(&app.auditor),
            None,
        )
        .await;
    assert_eq!(download.status, StatusCode::OK);
    assert_eq!(download.bytes, b"<script>alert(1)</script>");
    assert_eq!(
        download.headers[header::CONTENT_TYPE],
        "application/octet-stream"
    );
    assert_eq!(download.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert!(
        download.headers[header::CONTENT_DISPOSITION]
            .to_str()
            .expect("ascii")
            .starts_with("attachment; ")
    );
    let link_id = link.body["lines"][2]["evidence"][0]["id"].clone();
    let withdrawn = app
        .call(
            Method::POST,
            &format!("{base}/1/evidence/{link_id}/withdrawal"),
            &app.user,
            Some(json!({"edition": 5})),
        )
        .await;
    assert_eq!(withdrawn.status, StatusCode::OK, "{}", withdrawn.body);
    let twice = app
        .call(
            Method::POST,
            &format!("{base}/1/evidence/{link_id}/withdrawal"),
            &app.user,
            Some(json!({"edition": 6})),
        )
        .await;
    assert_eq!(
        (twice.status, twice.code()),
        (StatusCode::CONFLICT, "checklist-evidence-withdrawn")
    );

    // Submitting an incomplete revision names its lines.
    let incomplete = app
        .call(
            Method::POST,
            &format!("{base}/1/submission"),
            &app.user,
            Some(json!({"edition": 6})),
        )
        .await;
    assert_eq!(
        (incomplete.status, incomplete.code()),
        (StatusCode::CONFLICT, "checklist-incomplete")
    );
    assert_eq!(
        incomplete.body["lines"][0]["position"], 3,
        "{}",
        incomplete.body
    );
    assert_eq!(
        incomplete.body["lines"][0]["problems"],
        json!(["unanswered"])
    );
    let mut edition = 6;
    for i in 2..5 {
        let reply = app
            .call(
                Method::POST,
                &answer(i),
                &app.user,
                Some(json!({"value": "yes", "edition": edition})),
            )
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
        edition += 1;
    }
    let ready = app
        .call(Method::GET, &format!("{base}/1"), &app.user, None)
        .await;
    assert_eq!(ready.body["readyToSubmit"], true, "{}", ready.body);
    let submitted = app
        .call(
            Method::POST,
            &format!("{base}/1/submission"),
            &app.user,
            Some(json!({"edition": edition})),
        )
        .await;
    assert_eq!(submitted.status, StatusCode::OK, "{}", submitted.body);
    assert_eq!(submitted.body["checklist"]["status"], "submitted");
    edition += 1;
    let after = app
        .call(
            Method::POST,
            &answer(0),
            &app.user,
            Some(json!({"value": "yes", "edition": edition})),
        )
        .await;
    assert_eq!(
        (after.status, after.code()),
        (StatusCode::CONFLICT, "checklist-not-draft")
    );

    // Returned with its reason, submitted again.
    let reasonless = app
        .call(
            Method::POST,
            &format!("{base}/1/return"),
            &app.lead,
            Some(json!({"edition": edition})),
        )
        .await;
    assert_eq!(reasonless.status, StatusCode::BAD_REQUEST);
    let returned = app
        .call(
            Method::POST,
            &format!("{base}/1/return"),
            &app.lead,
            Some(json!({"reason": "Attach the pentest report.", "edition": edition})),
        )
        .await;
    assert_eq!(returned.status, StatusCode::OK, "{}", returned.body);
    assert_eq!(
        returned.body["checklist"]["returnReason"],
        "Attach the pentest report."
    );
    edition += 1;
    let resubmitted = app
        .call(
            Method::POST,
            &format!("{base}/1/submission"),
            &app.user,
            Some(json!({"edition": edition})),
        )
        .await;
    assert_eq!(resubmitted.status, StatusCode::OK, "{}", resubmitted.body);
    edition += 1;

    // The sign-off: a role that approves nothing is 403 before anything is read; an author under four-eyes
    // is refused and audited; an independent approver passes every check and meets the missing document.
    let user_sign = app
        .call(
            Method::POST,
            &format!("{base}/1/sign-off"),
            &app.user,
            Some(json!({"edition": edition})),
        )
        .await;
    assert_eq!(user_sign.status, StatusCode::FORBIDDEN);
    let author_sign = app
        .call(
            Method::POST,
            &format!("{base}/1/sign-off"),
            &app.lead,
            Some(json!({"edition": edition})),
        )
        .await;
    assert_eq!(
        (author_sign.status, author_sign.code()),
        (StatusCode::CONFLICT, "checklist-four-eyes"),
        "{}",
        author_sign.body
    );
    assert_eq!(app.audited("CHECKLIST_SIGN_OFF_REFUSED").await, 1);
    let stale_sign = app
        .call(
            Method::POST,
            &format!("{base}/1/sign-off"),
            &app.ciso,
            Some(json!({"edition": 1})),
        )
        .await;
    assert_eq!(
        (stale_sign.status, stale_sign.code()),
        (StatusCode::CONFLICT, "checklist-changed")
    );
    // Before the sign-off, the document is rendered on request, unsigned: the workbook and the statement.
    let draft = app
        .call(
            Method::GET,
            &format!("{base}/1/document"),
            &app.auditor,
            None,
        )
        .await;
    assert_eq!(draft.status, StatusCode::OK, "{}", draft.body);
    assert_eq!(
        draft.headers["content-disposition"],
        format!(
            "attachment; filename=\"checklist-project-{project}-revision-1.zip\"; filename*=UTF-8''checklist-project-{project}-revision-1.zip"
        )
    );
    let draft_parts =
        vectispire_domain::checklists::document_zip::entries(&draft.bytes).expect("a zip");
    let names: Vec<&str> = draft_parts.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(names, ["checklist.xlsx", "checklist.json"]);
    let unsigned: Value = serde_json::from_slice(&draft_parts[1].1).expect("json");
    assert_eq!(
        (unsigned["status"].clone(), unsigned["signed"].clone()),
        (json!("submitted"), json!(false))
    );
    assert_eq!(app.audited("CHECKLIST_EXPORTED").await, 1);

    let signed = app
        .call(
            Method::POST,
            &format!("{base}/1/sign-off"),
            &app.ciso,
            Some(json!({"edition": edition})),
        )
        .await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.body);
    assert_eq!(signed.body["checklist"]["status"], "signed_off");
    assert_eq!(app.audited("CHECKLIST_SIGNED_OFF").await, 1);
    let stored_sha: String = fixtures::texts(&app.db, "select sha256 from t_checklist_document")
        .await
        .expect("a stored document")
        .remove(0);

    // Served as stored, signed: the two parts and their detached signatures, which the published key verifies.
    let package = app
        .call(
            Method::GET,
            &format!("{base}/1/document"),
            &app.auditor,
            None,
        )
        .await;
    assert_eq!(package.status, StatusCode::OK);
    assert_eq!(
        vectispire_kernel::digest::sha256_hex(&package.bytes),
        stored_sha
    );
    let parts =
        vectispire_domain::checklists::document_zip::entries(&package.bytes).expect("a zip");
    let names: Vec<&str> = parts.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(
        names,
        [
            "checklist.xlsx",
            "checklist.json",
            "checklist.xlsx.sig",
            "checklist.json.sig"
        ]
    );
    let published = app
        .send(Method::GET, "/api/v1/crypto/public-key.pub", None, None)
        .await;
    let key =
        vectispire_crypto::cosign::PublicKey::parse(&String::from_utf8_lossy(&published.bytes))
            .expect("the published key");
    for (part, signature) in [(0, 2), (1, 3)] {
        assert!(
            key.verify(
                &parts[part].1,
                &String::from_utf8_lossy(&parts[signature].1)
            ),
            "{} verifies",
            parts[part].0
        );
    }
    let statement: Value = serde_json::from_slice(&parts[1].1).expect("json");
    assert_eq!(statement["signed"], true);
    assert_eq!(statement["signedOff"]["by"], "ciso");
    assert_eq!(statement["fourEyesRequired"], true);
    assert_eq!(statement["header"]["date"], statement["signedOff"]["at"]);
    let workbook = vectispire_domain::checklists::workbook::Workbook::read(&parts[0].1, 1 << 26)
        .expect("the signed workbook reads");
    assert!(
        workbook.sheet("Evidence").is_some(),
        "the Evidence sheet is added"
    );
    // A second download is the same bytes: nothing is rendered again.
    let again = app
        .call(
            Method::GET,
            &format!("{base}/1/document"),
            &app.auditor,
            None,
        )
        .await;
    assert_eq!(again.bytes, package.bytes);

    // History, context, audit.
    let history = app
        .call(
            Method::GET,
            &format!("{base}/1/items/{}/history", line(0)),
            &app.auditor,
            None,
        )
        .await;
    assert_eq!(
        history.body["answers"].as_array().map(Vec::len),
        Some(1),
        "{}",
        history.body
    );
    let context = app
        .call(Method::GET, &format!("{base}/context"), &app.user, None)
        .await;
    assert_eq!(context.body["latestRevision"], 1);
    assert_eq!(
        context.body["latestEdition"],
        edition + 1,
        "moved by the sign-off"
    );
    assert_eq!(app.audited("CHECKLIST_OPENED").await, 1);
    assert_eq!(app.audited("CHECKLIST_ANSWERED").await, 5);
    assert_eq!(app.audited("CHECKLIST_SUBMITTED").await, 2);
    assert_eq!(app.audited("CHECKLIST_RETURNED").await, 1);
    assert_eq!(app.audited("CHECKLIST_EVIDENCE_ADDED").await, 2);
    assert_eq!(app.audited("CHECKLIST_EVIDENCE_WITHDRAWN").await, 1);
}

#[tokio::test]
async fn a_measured_line_is_measured_answered_by_vectispire_and_a_move_carries_answers_to_confirm()
{
    let app = App::new("measured").await;
    app.published("release").await;
    let project = fixtures::project(&app.db, "Ledger", now())
        .await
        .expect("project");
    let repository = fixtures::repository(&app.db, "https://git.example/ledger.git", "ledger")
        .await
        .expect("repo");
    fixtures::file_in_project(&app.db, true, repository, project)
        .await
        .expect("filed");
    let base = format!("/api/v1/projects/{project}/checklists");
    let opened = app
        .call(
            Method::POST,
            &base,
            &app.user,
            Some(json!({"template": "release", "version": 1})),
        )
        .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    let first = opened.body["lines"][0]["itemId"].as_i64().expect("id");
    let yes = app
        .call(
            Method::POST,
            &format!("{base}/1/items/{first}/answers"),
            &app.user,
            Some(json!({"value": "yes", "edition": 1})),
        )
        .await;
    assert_eq!(yes.status, StatusCode::CREATED);

    // Version 2 binds the dependency analysis to line 1 and line 2: line 1's answer is carried, to be
    // confirmed; line 2, unanswered, is measured.
    let derived = app
        .call(
            Method::POST,
            "/api/v1/checklist-templates/release/versions/1/derive",
            &app.lead,
            None,
        )
        .await;
    let rule = json!({"kind": "dependency_analysis", "maxAgeDays": 7, "requireSchedule": false});
    let bound = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/release/versions/2/rules?revision=1",
            &app.lead,
            Some(json!({"items": [
                {"itemKey": derived.body["items"][0]["itemKey"], "rule": rule},
                {"itemKey": derived.body["items"][1]["itemKey"], "rule": rule}
            ]})),
        )
        .await;
    assert_eq!(bound.status, StatusCode::OK, "{}", bound.body);
    let published = app
        .call(
            Method::POST,
            "/api/v1/checklist-templates/release/versions/2/publish",
            &app.ciso,
            Some(json!({"revision": 2})),
        )
        .await;
    assert_eq!(published.status, StatusCode::OK, "{}", published.body);
    let moved = app
        .call(
            Method::POST,
            &base,
            &app.user,
            Some(json!({"template": "release", "version": 2, "edition": 2})),
        )
        .await;
    assert_eq!(moved.status, StatusCode::CREATED, "{}", moved.body);
    assert_eq!(moved.body["checklist"]["revision"], 2);
    assert_eq!(moved.body["checklist"]["supersedesRevision"], 1);
    let carried = &moved.body["lines"][0];
    assert_eq!(
        carried["answer"]["needsConfirmation"], true,
        "{}",
        moved.body
    );
    assert_eq!(carried["answer"]["answeredBy"], "user");
    // A "yes" where the measurement has no data is declared, not measured: its comment and a proof.
    assert_eq!(
        carried["problems"],
        json!([
            "awaiting_confirmation",
            "comment_required",
            "evidence_required"
        ])
    );
    // No scan: no data, so Vectispire answers nothing.
    assert_eq!(moved.body["lines"][1]["answer"], Value::Null);
    let same = app
        .call(
            Method::POST,
            &base,
            &app.user,
            Some(json!({"template": "release", "version": 2, "edition": 1})),
        )
        .await;
    assert_eq!(
        (same.status, same.code()),
        (StatusCode::CONFLICT, "checklist-same-version")
    );

    // The live measurements: no data, never examined; an answer resting on another digest is refused.
    let measurements = app
        .call(
            Method::GET,
            &format!("{base}/2/measurements"),
            &app.auditor,
            None,
        )
        .await;
    assert_eq!(measurements.status, StatusCode::OK, "{}", measurements.body);
    assert_eq!(measurements.body["live"], true);
    let second = &measurements.body["lines"][1];
    assert_eq!(
        second["measurement"]["outcome"], "no_data",
        "{}",
        measurements.body
    );
    assert_eq!(second["measurement"]["reason"], "never_examined");
    assert_eq!(second["reconciliation"], "unanswered");
    let digest = second["measurement"]["evidenceDigest"]
        .as_str()
        .expect("digest")
        .to_owned();
    let line = second["itemId"].as_i64().expect("id");
    let stale = app
        .call(
            Method::POST,
            &format!("{base}/2/items/{line}/answers"),
            &app.user,
            Some(json!({"value": "yes", "measurementDigest": "0", "edition": 1})),
        )
        .await;
    assert_eq!(
        (stale.status, stale.code()),
        (StatusCode::CONFLICT, "checklist-measurement-changed"),
        "{}",
        stale.body
    );
    assert_eq!(stale.body["lines"][0]["reason"], "never_examined");

    // A scan of the repository that analysed its dependencies and kept its SBOM: the line passes, and the
    // one-act answer answers it on the digest the person read.
    fixtures::history_scan(
        &app.db,
        &fixtures::HistoryScan {
            repository: Some(repository),
            container: None,
            status: "completed",
            created_at: Instant::utc(2026, 9, 30, 8, 0, 0).expect("instant"),
            sbom: Some("{}"),
            examined_types: Some("secret,vulnerability"),
            plugin_steps: None,
            version: None,
            detected_languages: None,
        },
    )
    .await
    .expect("scan");
    let read = app
        .call(
            Method::GET,
            &format!("{base}/2/measurements"),
            &app.user,
            None,
        )
        .await;
    let passing = &read.body["lines"][1];
    assert_eq!(passing["measurement"]["outcome"], "pass", "{}", read.body);
    assert_ne!(passing["measurement"]["evidenceDigest"], digest);
    let as_measured = app
        .call(
            Method::POST,
            &format!("{base}/2/answers/as-measured"),
            &app.user,
            Some(json!({"edition": 1, "lines": [{"itemId": line, "measurementDigest": passing["measurement"]["evidenceDigest"]}]})),
        )
        .await;
    assert_eq!(as_measured.status, StatusCode::OK, "{}", as_measured.body);
    assert_eq!(as_measured.body["answered"][0]["itemId"], line);
    assert_eq!(
        as_measured.body["skipped"][0]["reason"], "already_answered",
        "{}",
        as_measured.body
    );
    assert!(as_measured.body["checklist"]["lines"][1]["answer"]["measurementId"].is_i64());

    // Confirmed once; nothing left to confirm the second time.
    let first_line = carried["itemId"].as_i64().expect("id");
    let confirmed = app
        .call(
            Method::POST,
            &format!("{base}/2/items/{first_line}/confirmation"),
            &app.lead,
            Some(json!({"edition": 2})),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::CREATED, "{}", confirmed.body);
    let nothing = app
        .call(
            Method::POST,
            &format!("{base}/2/items/{first_line}/confirmation"),
            &app.lead,
            Some(json!({"edition": 3})),
        )
        .await;
    assert_eq!(
        (nothing.status, nothing.code()),
        (StatusCode::CONFLICT, "checklist-nothing-to-confirm")
    );

    // The rest answered; the submission stores each measurement with its answer.
    let mut edition = 3;
    for i in 2..5 {
        let item = moved.body["lines"][i]["itemId"].as_i64().expect("id");
        let reply = app
            .call(
                Method::POST,
                &format!("{base}/2/items/{item}/answers"),
                &app.user,
                Some(json!({"value": "yes", "edition": edition})),
            )
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
        edition += 1;
    }
    let submitted = app
        .call(
            Method::POST,
            &format!("{base}/2/submission"),
            &app.user,
            Some(json!({"edition": edition})),
        )
        .await;
    assert_eq!(submitted.status, StatusCode::OK, "{}", submitted.body);
    assert_eq!(
        fixtures::scalar(
            &app.db,
            "select count(*) from t_checklist_measurement where purpose = 'submission'"
        )
        .await
        .expect("count"),
        2
    );
    assert_eq!(app.audited("CHECKLIST_MOVED_TO_VERSION").await, 1);
}

/// Vectispire answers a fresh draft's passing line itself; a person's answer is never replaced, and a
/// "yes" against a failure is refused at submission.
#[tokio::test]
async fn vectispire_answers_a_passing_line_and_a_yes_against_a_failure_is_not_submitted() {
    let app = App::new("automatic").await;
    let imported = app
        .import("auto", &app.lead, &book(jvm::WORKBOOK_BASE64))
        .await;
    assert_eq!(imported.status, StatusCode::CREATED);
    let confirmed = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/auto/versions/1/layout?revision=1",
            &app.lead,
            Some(App::layout()),
        )
        .await;
    let key = confirmed.body["items"][0]["itemKey"].clone();
    let other = confirmed.body["items"][1]["itemKey"].clone();
    let bound = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/auto/versions/1/rules?revision=2",
            &app.lead,
            Some(json!({"items": [
                {"itemKey": key, "rule": {"kind": "dependency_analysis", "maxAgeDays": 7, "requireSchedule": false}},
                {"itemKey": other, "rule": {"kind": "findings_threshold", "maxAgeDays": 7, "scopes": ["builtin:secret"], "thresholds": {"critical": {"maxOpen": 0}}}}
            ]})),
        )
        .await;
    assert_eq!(bound.status, StatusCode::OK, "{}", bound.body);
    let published = app
        .call(
            Method::POST,
            "/api/v1/checklist-templates/auto/versions/1/publish",
            &app.ciso,
            Some(json!({"revision": 3})),
        )
        .await;
    assert_eq!(published.status, StatusCode::OK, "{}", published.body);
    let project = fixtures::project(&app.db, "Ledger", now())
        .await
        .expect("project");
    let repository = fixtures::repository(&app.db, "https://git.example/ledger.git", "ledger")
        .await
        .expect("repo");
    fixtures::file_in_project(&app.db, true, repository, project)
        .await
        .expect("filed");
    fixtures::history_scan(
        &app.db,
        &fixtures::HistoryScan {
            repository: Some(repository),
            container: None,
            status: "completed",
            created_at: Instant::utc(2026, 9, 30, 8, 0, 0).expect("instant"),
            sbom: Some("{}"),
            examined_types: Some("secret,vulnerability"),
            plugin_steps: None,
            version: None,
            detected_languages: None,
        },
    )
    .await
    .expect("scan");
    fixtures::backlog_issue(
        &app.db,
        &fixtures::BacklogIssue {
            repository: Some(repository),
            container: None,
            fingerprint: "f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0",
            kind: "secret",
            severity: Some("critical"),
            identifier: "generic-api-key",
            package_name: None,
            file_path: Some("config/app.env"),
            owasp_category: None,
            kev: false,
            direct: None,
            epss: None,
            triage_status: "open",
            state: "open",
            first_seen_at: now(),
            last_seen_at: now(),
            resolved_at: None,
        },
    )
    .await
    .expect("issue");
    let base = format!("/api/v1/projects/{project}/checklists");
    let opened = app
        .call(
            Method::POST,
            &base,
            &app.user,
            Some(json!({"template": "auto", "version": 1})),
        )
        .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    let first = &opened.body["lines"][0]["answer"];
    assert_eq!(first["value"], "yes", "{}", opened.body);
    assert_eq!(first["answeredByKind"], "system");
    assert_eq!(first["answeredBy"], "Vectispire");
    let second = &opened.body["lines"][1]["answer"];
    assert_eq!(second["value"], "no", "{}", opened.body);
    assert!(
        second["comment"]
            .as_str()
            .expect("comment")
            .starts_with("Measured by Vectispire (findings_threshold): Fail")
    );
    assert_eq!(opened.body["checklist"]["edition"], 2);
    // Vectispire is none of the revision's authors: only the opener is.
    assert_eq!(opened.body["authors"], json!(["user"]));

    // A person answers yes against the failure: refused at submission, naming the line.
    let second_id = opened.body["lines"][1]["itemId"].as_i64().expect("id");
    let yes = app
        .call(
            Method::POST,
            &format!("{base}/1/items/{second_id}/answers"),
            &app.user,
            Some(json!({"value": "yes", "edition": 2})),
        )
        .await;
    assert_eq!(yes.status, StatusCode::CREATED, "{}", yes.body);
    let mut edition = 3;
    for i in 2..5 {
        let item = opened.body["lines"][i]["itemId"].as_i64().expect("id");
        let reply = app
            .call(
                Method::POST,
                &format!("{base}/1/items/{item}/answers"),
                &app.user,
                Some(json!({"value": "yes", "edition": edition})),
            )
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
        edition += 1;
    }
    let refused = app
        .call(
            Method::POST,
            &format!("{base}/1/submission"),
            &app.user,
            Some(json!({"edition": edition})),
        )
        .await;
    assert_eq!(
        (refused.status, refused.code()),
        (StatusCode::CONFLICT, "checklist-measurement-contradicted"),
        "{}",
        refused.body
    );
    assert_eq!(refused.body["lines"][0]["position"], 2);
    assert_eq!(refused.body["lines"][0]["outcome"], "fail");
}

#[tokio::test]
async fn a_profile_is_linked_to_an_account_that_may_fill_the_checklist_in() {
    let app = App::new("contacts").await;
    app.published("release").await;
    vectispire_storage::settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("partitioned");
    let project = fixtures::project(&app.db, "Ledger", now())
        .await
        .expect("project");
    let repository = fixtures::repository(&app.db, "https://git.example/ledger.git", "ledger")
        .await
        .expect("repo");
    fixtures::file_in_project(&app.db, true, repository, project)
        .await
        .expect("filed");
    let base = format!("/api/v1/projects/{project}/checklists/contacts");

    // No checklist yet: no profile; a profile is only one the newest revision's lines name.
    let empty = app.call(Method::GET, &base, &app.auditor, None).await;
    assert_eq!(
        empty.body,
        json!({"projectId": project, "revision": null, "draft": false, "profiles": []})
    );
    let opened = app
        .call(
            Method::POST,
            &format!("/api/v1/projects/{project}/checklists"),
            &app.lead,
            Some(json!({"template": "release", "version": 1})),
        )
        .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    let listed = app.call(Method::GET, &base, &app.auditor, None).await;
    assert_eq!(
        listed.body["profiles"][0]["profile"], "SECURITY OFFICER",
        "{}",
        listed.body
    );
    assert_eq!(listed.body["profiles"][0]["openLines"], 2);
    assert_eq!(listed.body["profiles"][1]["profile"], "DEVELOPMENT LEAD");

    // The user sees no repository of the project: not a candidate, and refused as one.
    let user: i64 = fixtures::scalar(&app.db, "select id from t_user where username = 'user'")
        .await
        .expect("id");
    let candidates = app
        .call(Method::GET, &format!("{base}/candidates"), &app.lead, None)
        .await;
    assert_eq!(candidates.status, StatusCode::OK, "{}", candidates.body);
    let ids: Vec<i64> = candidates
        .body
        .as_array()
        .expect("list")
        .iter()
        .filter_map(|c| c["accountId"].as_i64())
        .collect();
    assert!(
        !ids.contains(&user) && ids.contains(&app.lead_id),
        "{ids:?}"
    );
    let refused = app
        .call(
            Method::PUT,
            &format!("{base}/SECURITY%20OFFICER"),
            &app.lead,
            Some(json!({"accountId": user})),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    let unknown = app
        .call(
            Method::PUT,
            &format!("{base}/NOBODY"),
            &app.lead,
            Some(json!({"accountId": app.lead_id})),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(
        app.call(
            Method::PUT,
            &format!("{base}/SECURITY%20OFFICER"),
            &app.auditor,
            Some(json!({"accountId": app.lead_id}))
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    // Linked once (audited once), shown with its gap — the lead has no address — then unlinked.
    let linked = app
        .call(
            Method::PUT,
            &format!("{base}/security%20officer"),
            &app.lead,
            Some(json!({"accountId": app.lead_id})),
        )
        .await;
    assert_eq!(linked.status, StatusCode::OK, "{}", linked.body);
    assert_eq!(linked.body["profiles"][0]["accountId"], app.lead_id);
    assert_eq!(linked.body["profiles"][0]["warning"], "no_email");
    // Whether the account linked is the caller's: the link's own answer, and a read — by its account alone,
    // a profile linked to nobody is nobody's.
    assert_eq!(linked.body["profiles"][0]["mine"], true, "{}", linked.body);
    assert_eq!(linked.body["profiles"][1]["mine"], false, "{}", linked.body);
    assert_eq!(
        app.call(Method::GET, &base, &app.lead, None).await.body["profiles"][0]["mine"],
        true
    );
    assert_eq!(
        app.call(Method::GET, &base, &app.auditor, None).await.body["profiles"][0]["mine"],
        false
    );
    let again = app
        .call(
            Method::PUT,
            &format!("{base}/SECURITY%20OFFICER"),
            &app.lead,
            Some(json!({"accountId": app.lead_id})),
        )
        .await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(
        app.call(Method::GET, &base, &app.auditor, None).await.body["profiles"][0]["warning"],
        "not_reminded"
    );
    let unlinked = app
        .call(
            Method::DELETE,
            &format!("{base}/SECURITY%20OFFICER"),
            &app.lead,
            None,
        )
        .await;
    assert_eq!(unlinked.status, StatusCode::OK);
    assert_eq!(unlinked.body["profiles"][0]["accountId"], Value::Null);
    assert_eq!(app.audited("CHECKLIST_CONTACT_CHANGED").await, 2);
}

/// Each line names its profiles by the contacts' keys — the reminders' split, so a screen filtering on them
/// agrees with the reminders on a shared cell, on two spellings of one profile and on `AUTO`, which names
/// nobody.
#[tokio::test]
async fn each_line_names_its_profiles_by_the_contacts_keys() {
    let app = App::new("line_profiles").await;
    app.published("release").await;
    let project = fixtures::project(&app.db, "Ledger", now())
        .await
        .expect("project");
    let opened = app
        .call(
            Method::POST,
            &format!("/api/v1/projects/{project}/checklists"),
            &app.lead,
            Some(json!({"template": "release", "version": 1})),
        )
        .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    for (position, contact) in [
        (2, "Security officer / development lead"),
        (3, "DEVELOPMENT lead"),
        (4, " auto "),
    ] {
        app_sql(
            &app,
            &format!(
                "update t_checklist_item set contact = '{contact}' where item_position = {position}"
            ),
        )
        .await;
    }
    let read = app
        .call(
            Method::GET,
            &format!("/api/v1/projects/{project}/checklists/1"),
            &app.auditor,
            None,
        )
        .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let per_line: Vec<Value> = read.body["lines"]
        .as_array()
        .expect("lines")
        .iter()
        .map(|line| line["profiles"].clone())
        .collect();
    assert_eq!(
        per_line,
        vec![
            json!(["SECURITY OFFICER"]),
            json!(["SECURITY OFFICER", "DEVELOPMENT LEAD"]),
            json!(["DEVELOPMENT LEAD"]),
            json!([]),
            json!(["DEVELOPMENT LEAD"]),
        ],
        "{}",
        read.body
    );
}

/// A repository's new evidence queues `checklist_answer`; the relay delivers it as Java's consumer does —
/// the draft of the repository's project answered by Vectispire — and settles the message.
#[tokio::test]
async fn the_relay_answers_a_draft_from_a_repository_s_new_evidence() {
    let app = App::new("relay").await;
    let imported = app
        .import("relay", &app.lead, &book(jvm::WORKBOOK_BASE64))
        .await;
    assert_eq!(imported.status, StatusCode::CREATED);
    let confirmed = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/relay/versions/1/layout?revision=1",
            &app.lead,
            Some(App::layout()),
        )
        .await;
    let key = confirmed.body["items"][0]["itemKey"].clone();
    let bound = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/relay/versions/1/rules?revision=2",
            &app.lead,
            Some(json!({"items": [{"itemKey": key, "rule": {"kind": "dependency_analysis", "maxAgeDays": 7, "requireSchedule": false}}]})),
        )
        .await;
    assert_eq!(bound.status, StatusCode::OK, "{}", bound.body);
    let published = app
        .call(
            Method::POST,
            "/api/v1/checklist-templates/relay/versions/1/publish",
            &app.ciso,
            Some(json!({"revision": 3})),
        )
        .await;
    assert_eq!(published.status, StatusCode::OK);
    let project = fixtures::project(&app.db, "Ledger", now())
        .await
        .expect("project");
    let repository = fixtures::repository(&app.db, "https://git.example/ledger.git", "ledger")
        .await
        .expect("repo");
    fixtures::file_in_project(&app.db, true, repository, project)
        .await
        .expect("filed");
    let base = format!("/api/v1/projects/{project}/checklists");
    let opened = app
        .call(
            Method::POST,
            &base,
            &app.user,
            Some(json!({"template": "relay", "version": 1})),
        )
        .await;
    assert_eq!(opened.status, StatusCode::CREATED);
    assert_eq!(
        opened.body["lines"][0]["answer"],
        Value::Null,
        "no scan yet: nothing to answer"
    );

    // The scan lands; its reaction is queued, as `results::record` queues it.
    fixtures::history_scan(
        &app.db,
        &fixtures::HistoryScan {
            repository: Some(repository),
            container: None,
            status: "completed",
            created_at: Instant::utc(2026, 9, 30, 8, 0, 0).expect("instant"),
            sbom: Some("{}"),
            examined_types: Some("vulnerability"),
            plugin_steps: None,
            version: None,
            detected_languages: None,
        },
    )
    .await
    .expect("scan");
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_outbox_message (id, message_type, payload, status, attempts, created_at)
             values ('00000000-0000-4000-8000-00000000c001', 'checklist_answer', '{{\"repository_id\":{repository}}}', 'pending', 0, '2026-10-01 09:00:00')"
        ),
    )
    .await
    .expect("queued");
    let relayed = vectispire_server::relay::relay(&app.state, 20).await;
    assert_eq!(relayed.sent, 1);
    assert_eq!(
        fixtures::texts(
            &app.db,
            "select status from t_outbox_message where message_type = 'checklist_answer'"
        )
        .await
        .expect("status"),
        ["sent"]
    );
    let read = app
        .call(Method::GET, &format!("{base}/1"), &app.user, None)
        .await;
    let answer = &read.body["lines"][0]["answer"];
    assert_eq!(answer["value"], "yes", "{}", read.body);
    assert_eq!(answer["answeredByKind"], "system");
    assert!(answer["measurementId"].is_i64());
    // Delivered again with nothing new: Vectispire states the same, so nothing is written.
    let edition = read.body["checklist"]["edition"].clone();
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_outbox_message (id, message_type, payload, status, attempts, created_at)
             values ('00000000-0000-4000-8000-00000000c002', 'checklist_answer', '{{\"repository_id\":{repository}}}', 'pending', 0, '2026-10-01 09:00:00')"
        ),
    )
    .await
    .expect("queued");
    assert_eq!(
        vectispire_server::relay::relay(&app.state, 20).await.sent,
        1
    );
    let again = app
        .call(Method::GET, &format!("{base}/1"), &app.user, None)
        .await;
    assert_eq!(again.body["checklist"]["edition"], edition);
}

/// The weekly reminders (decision 0044), started by the composition the binary starts: the contact linked to a
/// profile is written to at its own address with its lines, the CISO about the profile nobody is linked to —
/// once a week each, the audit log the ledger.
#[tokio::test]
async fn the_weekly_reminders_write_to_each_contact_and_to_the_cisos_once_a_week() {
    let smtp = fake_smtp::FakeSmtp::start(fake_smtp::Options {
        starttls: false,
        ..fake_smtp::Options::default()
    })
    .await;
    let port = smtp.port.to_string();
    let relay = vectispire_server::mail::Relay::from_lookup(
        &|name| match name {
            "VECTISPIRE_MAIL_HOST" => Some("127.0.0.1".to_owned()),
            "VECTISPIRE_MAIL_PORT" => Some(port.clone()),
            "VECTISPIRE_MAIL_STARTTLS" => Some("false".to_owned()),
            _ => None,
        },
        &|_| None,
        now(),
    )
    .expect("configuration");
    let app = App::with_mail("reminders", relay).await;
    app.published("release").await;
    let project = fixtures::project(&app.db, "Ledger", now())
        .await
        .expect("project");
    let repository = fixtures::repository(&app.db, "https://git.example/ledger.git", "ledger")
        .await
        .expect("repo");
    fixtures::file_in_project(&app.db, true, repository, project)
        .await
        .expect("filed");
    let opened = app
        .call(
            Method::POST,
            &format!("/api/v1/projects/{project}/checklists"),
            &app.lead,
            Some(json!({"template": "release", "version": 1})),
        )
        .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    fixtures::execute(
        &app.db,
        "update t_user set email = 'lead@example.org' where username = 'lead'",
    )
    .await
    .expect("address");
    fixtures::execute(
        &app.db,
        "update t_user set email = 'ciso@example.org' where username = 'ciso'",
    )
    .await
    .expect("address");
    let linked = app
        .call(
            Method::PUT,
            &format!("/api/v1/projects/{project}/checklists/contacts/SECURITY%20OFFICER"),
            &app.lead,
            Some(json!({"accountId": app.lead_id})),
        )
        .await;
    assert_eq!(linked.status, StatusCode::OK, "{}", linked.body);
    vectispire_storage::settings::put(&app.db, "checklist_reminders_enabled", "true")
        .await
        .expect("switched on");

    let jobs = vectispire_server::maintenance::spawn(&app.state);
    let mut marked = 0;
    for _ in 0..100 {
        marked = app.audited("CHECKLIST_REMINDER_SENT").await;
        if marked == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    for job in jobs {
        job.handle.abort();
    }
    assert_eq!(
        marked, 2,
        "the started tasks never wrote the week's reminders"
    );
    let ciso: i64 = fixtures::scalar(&app.db, "select id from t_user where username = 'ciso'")
        .await
        .expect("id");
    let resources = fixtures::texts(
        &app.db,
        "select resource_id from t_audit_log where operation_type = 'CHECKLIST_REMINDER_SENT' order by resource_id",
    )
    .await
    .expect("entries");
    assert_eq!(
        resources,
        vec![
            format!("2026-09-28/ciso/{ciso}"),
            format!("2026-09-28/contact/{}", app.lead_id)
        ]
    );
    let mut messages = smtp.messages();
    messages.sort_by_key(|session| session.recipients.clone());
    assert_eq!(messages.len(), 2);
    assert_eq!(
        messages[0].recipients,
        vec!["<ciso@example.org>".to_owned()]
    );
    assert_eq!(
        messages[0].decoded_header("Subject").as_deref(),
        Some("[Vectispire] 1 checklist profile without a contact")
    );
    assert!(
        messages[0]
            .body()
            .contains("profile Development lead — 3 lines: no account is linked to it"),
        "{}",
        messages[0].body()
    );
    assert_eq!(
        messages[1].recipients,
        vec!["<lead@example.org>".to_owned()]
    );
    assert_eq!(
        messages[1].decoded_header("Subject").as_deref(),
        Some("[Vectispire] 2 checklist lines wait for you")
    );
    assert!(
        messages[1]
            .body()
            .contains("Project \"Ledger\", profile Security officer — 2 lines"),
        "{}",
        messages[1].body()
    );

    // Once a week: the log says each went, whatever this process remembers.
    let mut ledger = vectispire_server::reminders::Ledger::default();
    assert_eq!(
        vectispire_server::reminders::run_once(&app.state, &mut ledger).await,
        0
    );
    assert_eq!(smtp.messages().len(), 2);
}

/// Java's `ChangeReviewRoutesTest`: a `change_review` line from the forge to the checklist — a GitLab over TLS
/// reached through the connection's pinned CA alone, a Community Edition answering 404 to the paid tiers' settings;
/// one target imported from it, one matched by its URL's identity; the hourly turn reading each, its claim keeping a
/// fresh reading from being read again; the forge switched off sending nothing and reading no data, then on again;
/// a target no connection knows, unlinked; a target filed out of the project, its reading swept.
#[tokio::test]
async fn change_review_lines_are_read_from_the_forge_by_the_hourly_turn() {
    use common::{Answer, FakeServer, Seen};
    use vectispire_domain::forges::reviews::ReviewBounds;
    use vectispire_kernel::instant::Duration;
    use vectispire_server::forges::reviews::read_due;

    let mut app = App::new("change_reviews").await;
    let imported_workbook = app
        .import("reviews", &app.lead, &book(jvm::WORKBOOK_BASE64))
        .await;
    assert_eq!(imported_workbook.status, StatusCode::CREATED);
    let confirmed = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/reviews/versions/1/layout?revision=1",
            &app.lead,
            Some(App::layout()),
        )
        .await;
    let key = confirmed.body["items"][0]["itemKey"].clone();
    let bound = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/reviews/versions/1/rules?revision=2",
            &app.lead,
            Some(json!({"items": [{"itemKey": key, "rule": {"kind": "change_review", "maxAgeDays": 1, "minimumApprovals": 1, "windowDays": 30, "minimumRatio": 1}}]})),
        )
        .await;
    assert_eq!(bound.status, StatusCode::OK, "{}", bound.body);
    let published = app
        .call(
            Method::POST,
            "/api/v1/checklist-templates/reviews/versions/1/publish",
            &app.ciso,
            Some(json!({"revision": 3})),
        )
        .await;
    assert_eq!(published.status, StatusCode::OK, "{}", published.body);
    // Into the test CA's validity: the connection's pinned CA is checked current at every use.
    app.state.clock.advance(Duration::days(70));
    let now = app.state.clock.now();
    // The sessions lapsed with the time: signed in again.
    app.lead = app.login("lead").await;
    app.user = app.login("user").await;
    app.auditor = app.login("auditor").await;
    let ago = |days: i64| (now - Duration::days(days)).to_string();

    let merge_request = |iid: i64, days: i64, author: i64| json!({"iid": iid, "state": "merged", "merged_at": ago(days), "updated_at": ago(days), "author": {"id": author}});
    let mr42 = json!([merge_request(5, 1, 7), merge_request(4, 9, 7)]);
    let mr43 = json!([merge_request(2, 2, 8)]);
    let listed = |id: i64, path: &str, branch: &str| {
        json!({"id": id, "path_with_namespace": path, "name": path.rsplit('/').next(), "namespace": {"full_path": "acme", "kind": "group"},
               "default_branch": branch, "archived": false, "visibility": "private", "last_activity_at": "2026-12-01T10:00:00Z",
               "http_url_to_repo": format!("https://git.example.org/{path}.git"), "ssh_url_to_repo": format!("git@git.example.org:{path}.git"),
               "web_url": format!("https://git.example.org/{path}")})
    };
    let projects = json!([
        listed(42, "acme/app", "main"),
        listed(43, "acme/web", "trunk")
    ]);
    let route = move |seen: &Seen| -> Answer {
        let target = seen.target.as_str();
        let approved = |users: &[i64]| {
            let by: Vec<Value> = users.iter().map(|u| json!({"user": {"id": u}})).collect();
            Answer::json(
                200,
                json!({"approved": !users.is_empty(), "approved_by": by}),
            )
        };
        match target {
            "/api/v4/personal_access_tokens/self" => Answer::json(
                200,
                json!({"scopes": ["read_api"], "active": true, "expires_at": "2027-06-01"}),
            ),
            "/api/v4/version" => Answer::json(200, json!({"version": "17.4.1"})),
            "/api/v4/user" => Answer::json(200, json!({"username": "bot", "bot": true})),
            t if t.starts_with("/api/v4/groups?") => {
                Answer::json(200, json!([{"full_path": "acme"}]))
            }
            t if t.starts_with("/api/v4/projects?") => Answer::json(200, projects.clone()),
            "/api/v4/projects/42" => Answer::json(
                200,
                json!({"id": 42, "path_with_namespace": "acme/app", "default_branch": "main"}),
            ),
            "/api/v4/projects/43" => Answer::json(
                200,
                json!({"id": 43, "path_with_namespace": "acme/web", "default_branch": "trunk"}),
            ),
            "/api/v4/projects/42/approvals" | "/api/v4/projects/43/approvals" => {
                Answer::json(404, json!({"message": "404 Not found"}))
            }
            t if t.starts_with("/api/v4/projects/42/merge_requests?state=merged&target_branch=main&updated_after=") => {
                Answer::json(200, mr42.clone())
            }
            t if t.starts_with("/api/v4/projects/43/merge_requests?state=merged&target_branch=trunk&updated_after=") => {
                Answer::json(200, mr43.clone())
            }
            t if t.starts_with("/api/v4/projects/42/merge_requests?state=merged&target_branch=develop&updated_after=") => {
                Answer::json(200, json!([]))
            }
            "/api/v4/projects/42/merge_requests/5/approvals" => approved(&[8]),
            "/api/v4/projects/42/merge_requests/4/approvals" => approved(&[7, 9]),
            "/api/v4/projects/43/merge_requests/2/approvals" => approved(&[7]),
            _ => Answer::json(404, json!({"message": "404 Not found"})),
        }
    };
    let gitlab = FakeServer::start_tls(route).await;
    let created = app
        .call(
            Method::POST,
            "/api/v1/forge-connections",
            &app.lead,
            Some(json!({"name": "Corp GitLab", "kind": "gitlab", "baseUrl": gitlab.secure_origin(),
                        "internalNetwork": true, "token": "glpat-read-only-token", "caPem": common::CA})),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let connection = created.body["id"].as_str().expect("id").to_owned();
    let discovery = app
        .call(
            Method::POST,
            &format!("/api/v1/forge-connections/{connection}/discoveries"),
            &app.lead,
            None,
        )
        .await;
    assert_eq!(discovery.status, StatusCode::ACCEPTED, "{}", discovery.body);
    vectispire_server::forges::worker::drain(&app.state).await;

    let project = fixtures::project(&app.db, "Checkout", now)
        .await
        .expect("project");
    let repository = |url: &'static str| {
        let db = app.db.clone();
        async move {
            let id = fixtures::repository(&db, url, "target")
                .await
                .expect("repository");
            fixtures::file_in_project(&db, true, id, project)
                .await
                .expect("filed");
            id
        }
    };
    let imported = repository("https://example.invalid/imported-under-another-name.git").await;
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_forge_import_link (repository_id, connection_id, forge_id, discovery_id, imported_at, imported_by)
             values ({imported}, '{connection}', '42', 1, '2026-12-01 10:00:00', 'lead')"
        ),
    )
    .await
    .expect("import link");
    // The discovery listed acme/web with this clone URL: the same repository, by its identity — scanned on its
    // default branch, trunk, which is the branch a line naming none reads.
    let by_url = repository("https://git.example.org/acme/web.git").await;
    fixtures::execute(
        &app.db,
        &format!("update t_repository set branch = 'trunk' where id = {by_url}"),
    )
    .await
    .expect("on trunk");

    let base = format!("/api/v1/projects/{project}/checklists");
    let opened = app
        .call(
            Method::POST,
            &base,
            &app.user,
            Some(json!({"template": "reviews", "version": 1})),
        )
        .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    async fn measured_line(app: &App, base: &str) -> Value {
        let reply = app
            .call(
                Method::GET,
                &format!("{base}/1/measurements"),
                &app.auditor,
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body["lines"][0]["measurement"].clone()
    }
    assert_eq!(
        measured_line(&app, &base).await["reason"],
        "never_examined",
        "nothing read yet: no data, never a pass"
    );

    let bounds = ReviewBounds::default();
    let before = gitlab.requests().len();
    assert_eq!(read_due(&app.state, &bounds).await, 2);
    let line = measured_line(&app, &base).await;
    assert_eq!(line["outcome"], "pass", "{line}");
    let asked: Vec<Seen> = gitlab.requests()[before..].to_vec();
    assert!(
        asked
            .iter()
            .all(|r| r.header("private-token") == Some("glpat-read-only-token")),
        "{asked:?}"
    );
    assert!(
        !asked.iter().any(|r| r.target.contains("approval_rules")),
        "the paid tiers' rules are not asked once the settings answered 404"
    );
    let rows = vectispire_storage::forge_reviews::all(&app.db)
        .await
        .expect("readings");
    assert_eq!(rows.len(), 2);
    for row in &rows {
        assert_eq!(row.state, "read");
        assert_eq!(row.claimed_until, None);
        assert_eq!(row.connection_id.as_deref(), Some(connection.as_str()));
        let evidence = row.evidence.as_deref().expect("evidence");
        assert_eq!(
            row.evidence_sha256.as_deref(),
            Some(vectispire_kernel::digest::sha256_hex(evidence).as_str()),
            "the look's digest is the stored evidence's"
        );
    }
    let by_url_row = rows
        .iter()
        .find(|r| r.repository_id == by_url)
        .expect("by URL");
    assert_eq!(
        by_url_row.forge_id.as_deref(),
        Some("43"),
        "matched by the identity of its URL"
    );
    assert!(
        by_url_row
            .evidence
            .as_deref()
            .is_some_and(|e| e.contains("\"branch\":\"trunk\"")),
        "the branch the target scans, the forge's default"
    );

    let requests = gitlab.requests().len();
    assert_eq!(
        read_due(&app.state, &bounds).await,
        0,
        "read an hour ago: not due again"
    );
    assert_eq!(gitlab.requests().len(), requests);

    // forge.gitlab switched off: the line reads no data, nothing is sent, the readings are kept and let go.
    vectispire_storage::integrations::switch(
        &app.db,
        vectispire_domain::integrations::Integration::ForgeGitlab,
        false,
        "test",
        now,
    )
    .await
    .expect("switch")
    .expect("switched");
    assert_eq!(
        measured_line(&app, &base).await["reason"],
        "forge_integration_disabled"
    );
    fixtures::execute(
        &app.db,
        "update t_forge_review_reading set read_at = '2026-12-01 10:00:00'",
    )
    .await
    .expect("stale");
    let requests = gitlab.requests().len();
    assert_eq!(read_due(&app.state, &bounds).await, 0);
    assert_eq!(
        gitlab.requests().len(),
        requests,
        "nothing sent to a disabled forge"
    );
    for row in vectispire_storage::forge_reviews::all(&app.db)
        .await
        .expect("readings")
    {
        assert_eq!(row.state, "read", "the reading is kept");
        assert_eq!(row.claimed_until, None, "the claim is let go");
    }
    vectispire_storage::integrations::switch(
        &app.db,
        vectispire_domain::integrations::Integration::ForgeGitlab,
        true,
        "test",
        now,
    )
    .await
    .expect("switch")
    .expect("switched");
    assert_eq!(
        read_due(&app.state, &bounds).await,
        2,
        "re-enabled: read again, as it was due"
    );
    assert_eq!(measured_line(&app, &base).await["outcome"], "pass");

    // A target no connection knows: unlinked, and the line says so.
    let elsewhere = repository("https://example.invalid/elsewhere.git").await;
    assert_eq!(read_due(&app.state, &bounds).await, 1);
    let line = measured_line(&app, &base).await;
    assert_eq!(
        (&line["outcome"], &line["reason"]),
        (&json!("no_data"), &json!("forge_unlinked")),
        "{line}"
    );
    let unlinked = vectispire_storage::forge_reviews::all(&app.db)
        .await
        .expect("readings")
        .into_iter()
        .find(|r| r.repository_id == elsewhere)
        .expect("its reading");
    assert_eq!(unlinked.state, "unlinked");
    assert!(
        unlinked
            .reason
            .as_deref()
            .is_some_and(|r| r.starts_with("no forge connection imported this repository"))
    );

    // Filed out of the project: no line asks, and the turn sweeps its reading.
    fixtures::execute(
        &app.db,
        &format!("update t_repository set project_id = null where id = {by_url}"),
    )
    .await
    .expect("filed out");
    read_due(&app.state, &bounds).await;
    let left: Vec<i64> = vectispire_storage::forge_reviews::all(&app.db)
        .await
        .expect("readings")
        .into_iter()
        .map(|r| r.repository_id)
        .collect();
    assert!(!left.contains(&by_url), "{left:?}");
    assert!(left.contains(&imported) && left.contains(&elsewhere));

    // acme/app imported a second time, on `develop` (decision 0037 §5): the line names no branch, and the
    // target is read on the branch it scans — never vouched for with the reviews of `main`.
    let develop = repository("https://example.invalid/imported-develop.git").await;
    fixtures::execute(
        &app.db,
        &format!("update t_repository set branch = 'develop' where id = {develop}"),
    )
    .await
    .expect("on develop");
    fixtures::execute(
        &app.db,
        &format!(
            "insert into t_forge_import_link (repository_id, connection_id, forge_id, discovery_id, imported_at, imported_by)
             values ({develop}, '{connection}', '42', 1, '2026-12-01 10:00:00', 'lead')"
        ),
    )
    .await
    .expect("a second target of acme/app");
    assert_eq!(read_due(&app.state, &bounds).await, 1);
    let on_develop = vectispire_storage::forge_reviews::all(&app.db)
        .await
        .expect("readings")
        .into_iter()
        .find(|r| r.repository_id == develop)
        .expect("its reading");
    assert_eq!(
        on_develop.wanted_branch, "",
        "keyed by the line's branch, none"
    );
    assert!(
        on_develop
            .evidence
            .as_deref()
            .is_some_and(|e| e.contains("\"branch\":\"develop\"")),
        "{on_develop:?}"
    );

    let jobs = vectispire_server::maintenance::spawn(&app.state);
    let names: Vec<&str> = jobs.iter().map(|job| job.name).collect();
    for job in &jobs {
        job.handle.abort();
    }
    assert!(names.contains(&"change-reviews"), "{names:?}");
}

/// A page of a project's revisions is cut by the statement — the versions and the superseded revisions named
/// for the page, even one on another page — and a page of candidates is cut after every account's whole-project
/// visibility was judged: each page is the full list's, and the full list is what each account read alone
/// answers.
#[tokio::test]
async fn the_revisions_and_the_candidates_page_as_their_whole_lists() {
    use vectispire_domain::solution_tree::Reader;
    let app = App::new("paging").await;
    app.published("release").await;
    vectispire_storage::settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("partitioned");
    let project = fixtures::project(&app.db, "Paged", now())
        .await
        .expect("project");
    let repositories = [
        fixtures::repository(&app.db, "https://git.example/paged-a.git", "paged-a")
            .await
            .expect("repo"),
        fixtures::repository(&app.db, "https://git.example/paged-b.git", "paged-b")
            .await
            .expect("repo"),
    ];
    for repository in repositories {
        fixtures::file_in_project(&app.db, true, repository, project)
            .await
            .expect("filed");
    }
    let base = format!("/api/v1/projects/{project}/checklists");
    let opened = app
        .call(
            Method::POST,
            &base,
            &app.lead,
            Some(json!({"template": "release", "version": 1})),
        )
        .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    // Seven superseded revisions under the open one, each superseding the one before it.
    app_sql(
        &app,
        &format!("update t_checklist set revision = 8 where project_id = {project}"),
    )
    .await;
    for revision in 1..=7 {
        app_sql(
            &app,
            &format!(
                "insert into t_checklist (project_id, template_id, template_version_id, revision, status, edition,
                                          author_id, author, opened_at, opened_by, superseded_at, superseded_by)
                 select project_id, template_id, template_version_id, {revision}, 'superseded', 1, author_id, author, opened_at,
                        opened_by, opened_at, 'lead'
                   from t_checklist where project_id = {project} and revision = 8"
            ),
        )
        .await;
    }
    for revision in 2..=8 {
        let previous = fixtures::scalar(
            &app.db,
            &format!(
                "select id from t_checklist where project_id = {project} and revision = {}",
                revision - 1
            ),
        )
        .await
        .expect("previous");
        app_sql(
            &app,
            &format!(
                "update t_checklist set supersedes_id = {previous} where project_id = {project} and revision = {revision}"
            ),
        )
        .await;
    }
    let whole = app.call(Method::GET, &base, &app.auditor, None).await;
    assert_eq!(whole.status, StatusCode::OK, "{}", whole.body);
    let rows = whole.body.as_array().expect("revisions").clone();
    let revisions: Vec<(i64, Value)> = rows
        .iter()
        .map(|r| {
            (
                r["revision"].as_i64().expect("revision"),
                r["supersedesRevision"].clone(),
            )
        })
        .collect();
    assert_eq!(
        revisions,
        (1..=8)
            .rev()
            .map(|r| (r, if r == 1 { Value::Null } else { json!(r - 1) }))
            .collect::<Vec<_>>(),
        "newest first, each naming the revision it superseded"
    );
    assert!(
        rows.iter().all(|r| r["templateSlug"] == "release"),
        "{}",
        whole.body
    );
    let mut paged = Vec::new();
    for offset in [0, 3, 6, 9] {
        let page = app
            .call(
                Method::GET,
                &format!("{base}?limit=3&offset={offset}"),
                &app.auditor,
                None,
            )
            .await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        paged.extend(page.body.as_array().expect("page").clone());
    }
    assert_eq!(paged, rows, "the pages are the whole list");

    // Candidates: the five accounts the fixture made, and seven users — four granted both repositories, one
    // granted one of them, one granted both and deactivated, one granted nothing.
    let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
    for (index, grants) in [2, 2, 1, 2, 0, 2, 2].into_iter().enumerate() {
        let id = users::insert(
            &app.db,
            &format!("member{index}"),
            None,
            Role::User,
            &hash,
            false,
            now(),
        )
        .await
        .expect("account");
        for repository in repositories.iter().take(grants) {
            fixtures::grant(&app.db, Some(id), None, "repository", *repository)
                .await
                .expect("grant");
        }
        if index == 3 {
            app_sql(
                &app,
                &format!("update t_user set is_active = false where id = {id}"),
            )
            .await;
        }
    }
    // What each account read alone answers — the list before its allowances were read together.
    let mut expected = Vec::new();
    for (account, _) in vectispire_storage::accounts::list(&app.db, now())
        .await
        .expect("accounts")
    {
        if !account.active || !account.role.can_fill_checklists() {
            continue;
        }
        let allowance =
            vectispire_storage::visibility::allowance(&app.db, account.id, account.role)
                .await
                .expect("allowance");
        if (Reader {
            visibility: &allowance.visibility,
            granted_projects: &allowance.granted_projects,
            narrowed_by_credential: false,
        })
        .sees_whole_project(project, &repositories)
        {
            expected.push(account.id);
        }
    }
    let candidates = format!("{base}/contacts/candidates");
    let whole = app.call(Method::GET, &candidates, &app.lead, None).await;
    assert_eq!(whole.status, StatusCode::OK, "{}", whole.body);
    let every = whole.body.as_array().expect("candidates").clone();
    let ids: Vec<i64> = every
        .iter()
        .map(|c| c["accountId"].as_i64().expect("id"))
        .collect();
    assert_eq!(ids, expected);
    assert!(ids.len() > 4, "more candidates than a page: {ids:?}");
    let mut paged = Vec::new();
    for offset in [0, 2, 4, 6, 8, 10] {
        let page = app
            .call(
                Method::GET,
                &format!("{candidates}?limit=2&offset={offset}"),
                &app.lead,
                None,
            )
            .await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        let page = page.body.as_array().expect("page").clone();
        assert!(page.len() <= 2);
        paged.extend(page);
    }
    assert_eq!(
        paged, every,
        "the pages are the whole list, judged before the cut"
    );
}

async fn app_sql(app: &App, sql: &str) {
    fixtures::execute(&app.db, sql).await.expect(sql);
}

/// The application layer is called with a context and an actor — no request, no router: the whole-project
/// guard refuses a hidden project in the words of an absent one, and lets the project through to a reader of
/// every repository filed in it.
#[tokio::test]
async fn the_checklist_service_is_called_without_a_request() {
    use vectispire_domain::checklists::Refusal;
    use vectispire_domain::visibility::Visibility;
    use vectispire_server::auth::{Actor, Client};
    use vectispire_server::checklists::service::{self, Context, Failure};
    let app = App::new("service").await;
    vectispire_storage::settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("partitioned");
    let project = fixtures::project(&app.db, "Direct", now())
        .await
        .expect("project");
    let repository = fixtures::repository(&app.db, "https://git.example/direct.git", "direct")
        .await
        .expect("repo");
    fixtures::file_in_project(&app.db, true, repository, project)
        .await
        .expect("filed");
    let user: i64 = fixtures::scalar(&app.db, "select id from t_user where username = 'user'")
        .await
        .expect("id");
    let actor = Actor {
        id: user,
        username: "user".to_owned(),
        role: Role::User,
        restriction: Visibility::Everything,
        recorded_as: "user".to_owned(),
        client: Client {
            address: "10.0.0.7".to_owned(),
            user_agent: None,
        },
    };
    let ctx = Context::from(&app.state);
    let hidden = actor.allowance(&app.db).await.expect("allowance");
    match service::project(&ctx, &actor, &hidden, project).await {
        Err(Failure::Refused(Refusal::NotFound(sentence))) => {
            assert_eq!(sentence, "Project not found.");
        }
        other => panic!("a hidden project is absent: {other:?}"),
    }
    fixtures::grant(&app.db, Some(user), None, "repository", repository)
        .await
        .expect("grant");
    let granted = actor.allowance(&app.db).await.expect("allowance");
    let seen = service::project(&ctx, &actor, &granted, project)
        .await
        .expect("the whole project seen");
    assert_eq!(
        (seen.id, seen.repositories.as_slice()),
        (project, &[repository][..])
    );
    assert!(
        service::list(&ctx, &seen, None)
            .await
            .expect("revisions")
            .is_empty()
    );
}

/// `PUT …/versions/{ordinal}/pairs`: who may pair a draft's items, what is refused before anything is read,
/// and a pairing that gives the added item the removed one's key — so a project's answer follows it.
#[tokio::test]
async fn a_draft_s_reworded_item_is_paired_with_the_one_it_replaces() {
    let app = App::new("pairs").await;
    app.published("release").await;
    let before: Vec<String> = app.version("release", 1).await["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["itemKey"].as_str().expect("key").to_owned())
        .collect();
    let derived = app
        .call(
            Method::POST,
            "/api/v1/checklist-templates/release/versions/1/derive",
            &app.lead,
            None,
        )
        .await;
    assert_eq!(derived.status, StatusCode::CREATED, "{}", derived.body);
    // Every line reworded: the control is read from the objective's column, so each key is new.
    let mut reworded = App::layout();
    reworded["columns"]["control"] = json!("B");
    reworded["columns"]["objective"] = json!("C");
    let confirmed = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/release/versions/2/layout?revision=1",
            &app.lead,
            Some(reworded),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{}", confirmed.body);
    let added: Vec<String> = confirmed.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["itemKey"].as_str().expect("key").to_owned())
        .collect();
    assert!(
        added.iter().all(|key| !before.contains(key)),
        "{added:?} {before:?}"
    );
    let path = "/api/v1/checklist-templates/release/versions/2/pairs?revision=2";
    let one = json!({"pairs": [{"added": added[0], "removed": before[0]}]});

    // Who may: anonymous 401; a role that writes no governance 403, the auditor's included.
    let anonymous = app
        .send(
            Method::PUT,
            path,
            None,
            Some(("application/json", one.to_string().into_bytes())),
        )
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    for token in [&app.user, &app.auditor] {
        let refused = app.call(Method::PUT, path, token, Some(one.clone())).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    }

    // Refused at the edge, then against the versions.
    let unstated = app
        .call(Method::PUT, path, &app.lead, Some(json!({})))
        .await;
    assert_eq!(
        (unstated.status, unstated.detail()),
        (
            StatusCode::BAD_REQUEST,
            "State the pairs — an empty list clears them."
        )
    );
    let half = app
        .call(
            Method::PUT,
            path,
            &app.lead,
            Some(json!({"pairs": [{"added": added[0]}]})),
        )
        .await;
    assert_eq!(half.status, StatusCode::BAD_REQUEST, "{}", half.body);
    let kept = app
        .call(
            Method::PUT,
            path,
            &app.lead,
            Some(json!({"pairs": [{"added": before[1], "removed": before[0]}]})),
        )
        .await;
    assert_eq!(kept.status, StatusCode::BAD_REQUEST, "{}", kept.body);
    assert!(
        kept.detail()
            .starts_with("An item paired by hand must be one the new version adds"),
        "{}",
        kept.detail()
    );
    let twice = app
        .call(
            Method::PUT,
            path,
            &app.lead,
            Some(json!({"pairs": [
                {"added": added[0], "removed": before[0]},
                {"added": added[1], "removed": before[0]}
            ]})),
        )
        .await;
    assert_eq!(twice.status, StatusCode::BAD_REQUEST, "{}", twice.body);
    assert!(
        twice.detail().ends_with("is paired twice."),
        "{}",
        twice.detail()
    );
    let stale = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/release/versions/2/pairs?revision=1",
            &app.lead,
            Some(one.clone()),
        )
        .await;
    assert_eq!(stale.status, StatusCode::CONFLICT, "{}", stale.body);
    let published = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/release/versions/1/pairs?revision=2",
            &app.lead,
            Some(one.clone()),
        )
        .await;
    assert_eq!(
        (published.status, published.code()),
        (StatusCode::CONFLICT, "checklist-template-not-draft")
    );
    let missing = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/release/versions/9/pairs?revision=1",
            &app.lead,
            Some(one.clone()),
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    // A first version follows nothing: there is nothing to pair with.
    let first = app
        .import("first", &app.lead, &book(jvm::WORKBOOK_BASE64))
        .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
    let laid_out = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/first/versions/1/layout?revision=1",
            &app.lead,
            Some(App::layout()),
        )
        .await;
    assert_eq!(laid_out.status, StatusCode::OK, "{}", laid_out.body);
    let alone = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/first/versions/1/pairs?revision=2",
            &app.lead,
            Some(json!({"pairs": []})),
        )
        .await;
    assert_eq!(alone.status, StatusCode::CONFLICT, "{}", alone.body);
    assert!(
        alone
            .detail()
            .contains("there is nothing to pair its items with"),
        "{}",
        alone.detail()
    );
    assert_eq!(app.audited("CHECKLIST_TEMPLATE_ITEMS_PAIRED").await, 0);

    // Paired: the added item takes the removed one's key, the others keep theirs; the pairs are stored.
    let paired = app.call(Method::PUT, path, &app.lead, Some(one)).await;
    assert_eq!(paired.status, StatusCode::OK, "{}", paired.body);
    let keys: Vec<&str> = paired.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["itemKey"].as_str().expect("key"))
        .collect();
    assert_eq!(keys[0], before[0]);
    assert_eq!(
        keys[1..],
        added[1..].iter().map(String::as_str).collect::<Vec<_>>()[..]
    );
    assert_eq!(
        paired.body["pairs"],
        json!([{"added": added[0], "removed": before[0]}])
    );
    assert_eq!(paired.body["version"]["revision"], 3);
    assert_eq!(app.audited("CHECKLIST_TEMPLATE_ITEMS_PAIRED").await, 1);
    // An empty list clears them: every key is the one read again.
    let cleared = app
        .call(
            Method::PUT,
            "/api/v1/checklist-templates/release/versions/2/pairs?revision=3",
            &app.ciso,
            Some(json!({"pairs": []})),
        )
        .await;
    assert_eq!(cleared.status, StatusCode::OK, "{}", cleared.body);
    assert_eq!(cleared.body["pairs"], json!([]));
    assert_eq!(cleared.body["items"][0]["itemKey"], added[0]);
}

/// `GET …/checklists/context`, `GET …/checklists/offered` and `POST …/checklists/{revision}/reopen`, behind
/// the whole-project guard: what the page reads before a checklist exists, the versions it may open, and a
/// signed-off revision reopened as the next one with its answers carried.
#[tokio::test]
async fn the_context_the_offer_and_a_reopening_behind_the_project_guard() {
    let app = App::new("reopen").await;
    let project = fixtures::project(&app.db, "Ledger", now())
        .await
        .expect("project");
    let first = fixtures::repository(&app.db, "https://git.example/ledger.git", "ledger")
        .await
        .expect("repo");
    let second = fixtures::repository(&app.db, "https://git.example/ledger-ui.git", "ledger-ui")
        .await
        .expect("repo");
    for repository in [first, second] {
        fixtures::file_in_project(&app.db, true, repository, project)
            .await
            .expect("filed");
    }
    let base = format!("/api/v1/projects/{project}/checklists");

    // Before anything is published: the project named, no revision; nothing offered.
    let context = app
        .call(Method::GET, &format!("{base}/context"), &app.auditor, None)
        .await;
    assert_eq!(context.status, StatusCode::OK, "{}", context.body);
    assert_eq!(
        context.body,
        json!({"projectId": project, "projectName": "Ledger", "latestRevision": null, "latestEdition": null,
               "templates": []})
    );
    let offered = app
        .call(Method::GET, &format!("{base}/offered"), &app.auditor, None)
        .await;
    assert_eq!(
        (offered.status, offered.body.clone()),
        (StatusCode::OK, json!([]))
    );
    app.published("release").await;
    let offered = app
        .call(Method::GET, &format!("{base}/offered"), &app.user, None)
        .await;
    assert_eq!(offered.status, StatusCode::OK, "{}", offered.body);
    let versions = offered.body.as_array().expect("versions");
    assert_eq!(versions.len(), 1, "{}", offered.body);
    assert_eq!(
        (
            versions[0]["templateSlug"].clone(),
            versions[0]["version"].clone(),
            versions[0]["itemCount"].clone()
        ),
        (json!("release"), json!(1), json!(5))
    );

    // Who may read: anonymous 401; an account granted part of the project, or a project that does not
    // exist, 404 alike; an id that is not one, 400.
    vectispire_storage::settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("partitioned");
    let user: i64 = fixtures::scalar(&app.db, "select id from t_user where username = 'user'")
        .await
        .expect("id");
    fixtures::grant(&app.db, Some(user), None, "repository", first)
        .await
        .expect("grant");
    for read in ["context", "offered"] {
        let anonymous = app
            .send(Method::GET, &format!("{base}/{read}"), None, None)
            .await;
        assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED, "{read}");
        let partial = app
            .call(Method::GET, &format!("{base}/{read}"), &app.user, None)
            .await;
        assert_eq!(
            (partial.status, partial.detail()),
            (StatusCode::NOT_FOUND, "Project not found."),
            "{read}"
        );
        let absent = app
            .call(
                Method::GET,
                &format!("/api/v1/projects/999999/checklists/{read}"),
                &app.lead,
                None,
            )
            .await;
        assert_eq!(absent.status, StatusCode::NOT_FOUND, "{read}");
        let invalid = app
            .call(
                Method::GET,
                &format!("/api/v1/projects/ledger/checklists/{read}"),
                &app.lead,
                None,
            )
            .await;
        assert_eq!(
            (invalid.status, invalid.detail()),
            (StatusCode::BAD_REQUEST, "Invalid project id: \"ledger\"."),
            "{read}"
        );
    }
    fixtures::grant(&app.db, Some(user), None, "repository", second)
        .await
        .expect("grant");

    // A revision signed off: opened, every line answered yes, submitted, signed by an independent CISO.
    let opened = app
        .call(
            Method::POST,
            &base,
            &app.user,
            Some(json!({"template": "release", "version": 1})),
        )
        .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    let mut edition = 1;
    for line in opened.body["lines"].as_array().expect("lines") {
        let item = line["itemId"].as_i64().expect("id");
        let answered = app
            .call(
                Method::POST,
                &format!("{base}/1/items/{item}/answers"),
                &app.user,
                Some(json!({"value": "yes", "edition": edition})),
            )
            .await;
        assert_eq!(answered.status, StatusCode::CREATED, "{}", answered.body);
        edition += 1;
    }
    let reopen = format!("{base}/1/reopen");
    // A draft is not reopened.
    let draft = app
        .call(
            Method::POST,
            &reopen,
            &app.user,
            Some(json!({"edition": edition})),
        )
        .await;
    assert_eq!(
        (draft.status, draft.code()),
        (StatusCode::CONFLICT, "checklist-not-signed-off"),
        "{}",
        draft.body
    );
    let submitted = app
        .call(
            Method::POST,
            &format!("{base}/1/submission"),
            &app.user,
            Some(json!({"edition": edition})),
        )
        .await;
    assert_eq!(submitted.status, StatusCode::OK, "{}", submitted.body);
    edition += 1;
    let signed = app
        .call(
            Method::POST,
            &format!("{base}/1/sign-off"),
            &app.ciso,
            Some(json!({"edition": edition})),
        )
        .await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.body);
    let context = app
        .call(Method::GET, &format!("{base}/context"), &app.user, None)
        .await;
    assert_eq!(context.body["latestRevision"], 1);
    let edition = context.body["latestEdition"].as_i64().expect("edition");

    // Who may reopen: anonymous 401, the auditor 403, an account outside the project 404.
    let anonymous = app
        .send(
            Method::POST,
            &reopen,
            None,
            Some((
                "application/json",
                json!({"edition": edition}).to_string().into_bytes(),
            )),
        )
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let auditor = app
        .call(
            Method::POST,
            &reopen,
            &app.auditor,
            Some(json!({"edition": edition})),
        )
        .await;
    assert_eq!(auditor.status, StatusCode::FORBIDDEN);
    app_sql(
        &app,
        &format!("delete from t_user_target where user_id = {user} and target_id = {second}"),
    )
    .await;
    let outside = app
        .call(
            Method::POST,
            &reopen,
            &app.user,
            Some(json!({"edition": edition})),
        )
        .await;
    assert_eq!(
        (outside.status, outside.detail()),
        (StatusCode::NOT_FOUND, "Project not found.")
    );

    // Refused: no edition, an edition not the one read, a revision that is not a number or does not exist.
    let unread = app
        .call(Method::POST, &reopen, &app.lead, Some(json!({})))
        .await;
    assert_eq!(unread.status, StatusCode::BAD_REQUEST, "{}", unread.body);
    let stale = app
        .call(
            Method::POST,
            &reopen,
            &app.lead,
            Some(json!({"edition": edition - 1})),
        )
        .await;
    assert_eq!(
        (stale.status, stale.code()),
        (StatusCode::CONFLICT, "checklist-changed"),
        "{}",
        stale.body
    );
    let word = app
        .call(
            Method::POST,
            &format!("{base}/first/reopen"),
            &app.lead,
            Some(json!({"edition": edition})),
        )
        .await;
    assert_eq!(word.status, StatusCode::BAD_REQUEST, "{}", word.body);
    let absent = app
        .call(
            Method::POST,
            &format!("{base}/9/reopen"),
            &app.lead,
            Some(json!({"edition": edition})),
        )
        .await;
    assert_eq!(absent.status, StatusCode::NOT_FOUND, "{}", absent.body);
    assert_eq!(app.audited("CHECKLIST_REOPENED").await, 0);

    // Reopened: revision 2 on the same version, every answer carried; the signed one untouched.
    let reopened = app
        .call(
            Method::POST,
            &reopen,
            &app.lead,
            Some(json!({"edition": edition})),
        )
        .await;
    assert_eq!(reopened.status, StatusCode::CREATED, "{}", reopened.body);
    assert_eq!(reopened.body["checklist"]["revision"], 2);
    assert_eq!(reopened.body["checklist"]["status"], "draft");
    assert_eq!(reopened.body["checklist"]["supersedesRevision"], 1);
    let lines = reopened.body["lines"].as_array().expect("lines");
    assert_eq!(lines.len(), 5);
    assert!(
        lines.iter().all(|line| line["answer"]["value"] == "yes"),
        "{}",
        reopened.body
    );
    let signed_still = app
        .call(Method::GET, &format!("{base}/1"), &app.auditor, None)
        .await;
    assert_eq!(signed_still.body["checklist"]["status"], "signed_off");
    assert_eq!(app.audited("CHECKLIST_REOPENED").await, 1);
    // Reopened once: revision 1 has been followed, revision 2 is a draft.
    let again = app
        .call(
            Method::POST,
            &reopen,
            &app.lead,
            Some(json!({"edition": edition + 1})),
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
    let context = app
        .call(Method::GET, &format!("{base}/context"), &app.auditor, None)
        .await;
    assert_eq!(context.body["latestRevision"], 2);
}

#[tokio::test]
async fn multi_template_contacts_and_reminders_are_scoped_per_template() {
    let smtp = fake_smtp::FakeSmtp::start(fake_smtp::Options {
        starttls: false,
        ..fake_smtp::Options::default()
    })
    .await;
    let port = smtp.port.to_string();
    let relay = vectispire_server::mail::Relay::from_lookup(
        &|name| match name {
            "VECTISPIRE_MAIL_HOST" => Some("127.0.0.1".to_owned()),
            "VECTISPIRE_MAIL_PORT" => Some(port.clone()),
            "VECTISPIRE_MAIL_STARTTLS" => Some("false".to_owned()),
            _ => None,
        },
        &|_| None,
        now(),
    )
    .expect("configuration");
    let app = App::with_mail("multi_template_contacts", relay).await;
    app.published("release").await;
    app.published("ops").await;

    let project = fixtures::project(&app.db, "MultiTemplate", now())
        .await
        .expect("project");
    let repository = fixtures::repository(&app.db, "https://git.example/multi.git", "multi")
        .await
        .expect("repo");
    fixtures::file_in_project(&app.db, true, repository, project)
        .await
        .expect("filed");

    for template in ["release", "ops"] {
        let opened = app
            .call(
                Method::POST,
                &format!("/api/v1/projects/{project}/checklists"),
                &app.lead,
                Some(json!({"template": template, "version": 1})),
            )
            .await;
        assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    }

    fixtures::execute(
        &app.db,
        "update t_user set email = 'lead@example.test' where username = 'lead'",
    )
    .await
    .expect("lead email");
    fixtures::execute(
        &app.db,
        "update t_user set email = 'ciso@example.test' where username = 'ciso'",
    )
    .await
    .expect("ciso email");
    let ciso_id: i64 = fixtures::scalar(&app.db, "select id from t_user where username = 'ciso'")
        .await
        .expect("ciso id");

    let base = format!("/api/v1/projects/{project}/checklists/contacts");
    let listed = app.call(Method::GET, &base, &app.auditor, None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    // Two open drafts (one per template), each with 2 SECURITY OFFICER lines => 4 open lines total.
    let sec = listed.body["profiles"]
        .as_array()
        .expect("profiles")
        .iter()
        .find(|p| p["profile"] == "SECURITY OFFICER")
        .expect("SECURITY OFFICER");
    assert_eq!(sec["openLines"], 4, "{}", listed.body);

    let linked = app
        .call(
            Method::PUT,
            &format!("{base}/SECURITY%20OFFICER"),
            &app.lead,
            Some(json!({"accountId": app.lead_id})),
        )
        .await;
    assert_eq!(linked.status, StatusCode::OK, "{}", linked.body);

    // Re-link only `ops` to `ciso` at the storage level: `release` keeps `lead`.
    let ops_template = vectispire_storage::checklists::template(&app.db, "ops")
        .await
        .expect("ops")
        .expect("ops row");
    let previous = vectispire_storage::checklists::link(
        &app.db,
        project,
        ops_template.id,
        "SECURITY OFFICER",
        ciso_id,
        "ciso",
        now(),
    )
    .await
    .expect("relink ops");
    assert_eq!(previous, Some(app.lead_id));

    vectispire_storage::settings::put(&app.db, "checklist_reminders_enabled", "true")
        .await
        .expect("reminders on");
    let mut ledger = vectispire_server::reminders::Ledger::default();
    let sent = vectispire_server::reminders::run_once(&app.state, &mut ledger).await;
    assert!(
        sent >= 2,
        "expected reminders for both contacts, got {sent}"
    );

    let messages = smtp.messages();
    let recipients: Vec<&str> = messages
        .iter()
        .flat_map(|m| m.recipients.iter().map(String::as_str))
        .collect();
    assert!(
        recipients.contains(&"<lead@example.test>") && recipients.contains(&"<ciso@example.test>"),
        "expected both lead and ciso to be reminded: {recipients:?}"
    );
}

/// The simplified view's home and its "who to ask" (`/api/v1/me/…`): the lines linked to the caller, counted as
/// the weekly reminder counts them, only on a project the caller may still fill in; the champions of its teams,
/// the CISOs and the other contacts of its checklists, by name — never by an address.
#[tokio::test]
async fn the_home_counts_the_lines_that_ask_me_and_names_whom_to_ask() {
    let app = App::new("my_work").await;
    app.published("release").await;
    let project = fixtures::project(&app.db, "Ledger", now())
        .await
        .expect("project");
    let repository = fixtures::repository(&app.db, "https://git.example/ledger.git", "ledger")
        .await
        .expect("repo");
    fixtures::file_in_project(&app.db, true, repository, project)
        .await
        .expect("filed");
    vectispire_storage::settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("partitioned");
    let id = async |name: &str| -> i64 {
        fixtures::scalar(
            &app.db,
            &format!("select id from t_user where username = '{name}'"),
        )
        .await
        .expect("id")
    };
    let (user, ciso) = (id("user").await, id("ciso").await);
    fixtures::grant(&app.db, Some(user), None, "repository", repository)
        .await
        .expect("grant");
    let opened = app
        .call(
            Method::POST,
            &format!("/api/v1/projects/{project}/checklists"),
            &app.lead,
            Some(json!({"template": "release", "version": 1})),
        )
        .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    for (profile, account) in [("SECURITY%20OFFICER", user), ("DEVELOPMENT%20LEAD", ciso)] {
        let linked = app
            .call(
                Method::PUT,
                &format!("/api/v1/projects/{project}/checklists/contacts/{profile}"),
                &app.lead,
                Some(json!({"accountId": account})),
            )
            .await;
        assert_eq!(linked.status, StatusCode::OK, "{}", linked.body);
    }
    fixtures::execute(
        &app.db,
        "update t_user set display_name = 'Carla Ruiz' where username = 'ciso'",
    )
    .await
    .expect("named");

    let lines = async |token: &str| {
        app.call(Method::GET, "/api/v1/me/checklist-lines", token, None)
            .await
    };
    let mine = lines(&app.user).await;
    assert_eq!(mine.status, StatusCode::OK, "{}", mine.body);
    assert_eq!(
        mine.body,
        json!([{"projectId": project, "projectName": "Ledger", "profiles": ["Security officer"], "openLines": 2}]),
        "the plain account's own profile, the reminder's count"
    );
    assert_eq!(
        lines(&app.ciso).await.body,
        json!([{"projectId": project, "projectName": "Ledger", "profiles": ["Development lead"], "openLines": 3}])
    );
    assert_eq!(
        lines(&app.auditor).await.body,
        json!([]),
        "an auditor fills nothing in: nothing asks it"
    );
    assert_eq!(
        lines(&app.lead).await.body,
        json!([]),
        "nothing is linked to the lead"
    );

    // A team with two champions — one deactivated — and a champion shown under an address, which is not handed out.
    let team = fixtures::team(&app.db, "Payments", now())
        .await
        .expect("team");
    let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
    for (name, display, active) in [
        ("chloe", Some("Chloé Martin"), true),
        ("gone", Some("Gone Champion"), false),
        ("dan@example.org", Some("dan@example.org"), true),
    ] {
        let champion = users::insert(
            &app.db,
            name,
            display,
            Role::SecurityChampion,
            &hash,
            false,
            now(),
        )
        .await
        .expect("champion");
        if !active {
            fixtures::execute(
                &app.db,
                &format!("update t_user set is_active = false where id = {champion}"),
            )
            .await
            .expect("deactivated");
        }
        fixtures::member(&app.db, team, champion)
            .await
            .expect("member");
    }
    fixtures::member(&app.db, team, user).await.expect("member");
    let asked = app
        .call(Method::GET, "/api/v1/me/who-to-ask", &app.user, None)
        .await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    assert_eq!(
        asked.body,
        json!({
            "teams": [{"team": "Payments", "champions": [{"name": "Chloé Martin"}, {"name": null}]}],
            "cisos": [{"name": "Carla Ruiz"}],
            "checklistContacts": [{"projectId": project, "projectName": "Ledger", "profile": "Development lead", "person": {"name": "Carla Ruiz"}}]
        }),
        "the deactivated champion is nobody to ask; the one shown under an address is listed without it; \
         the caller's own profile is not a contact to ask"
    );
    let ciso_asks = app
        .call(Method::GET, "/api/v1/me/who-to-ask", &app.ciso, None)
        .await;
    assert_eq!(
        ciso_asks.body["cisos"],
        json!([]),
        "a CISO is not told to ask itself"
    );
    assert_eq!(
        ciso_asks.body["checklistContacts"][0]["person"],
        json!({"name": null}),
        "the plain account has no name to show: listed, not dropped"
    );

    // The grant gone, the link left behind names nothing: neither the project's lines nor its contacts.
    fixtures::execute(
        &app.db,
        &format!("delete from t_user_target where user_id = {user}"),
    )
    .await
    .expect("revoked");
    assert_eq!(lines(&app.user).await.body, json!([]));
    assert_eq!(
        app.call(Method::GET, "/api/v1/me/who-to-ask", &app.user, None)
            .await
            .body["checklistContacts"],
        json!([])
    );
    // Signed out, there is nobody to read about.
    for path in ["/api/v1/me/checklist-lines", "/api/v1/me/who-to-ask"] {
        assert_eq!(
            app.send(Method::GET, path, None, None).await.status,
            StatusCode::UNAUTHORIZED
        );
    }
}

/// "Is this being used?" (`/api/v1/adoption`): each role's accounts, sign-ins in the last 30 days and views, and
/// whom the checklists wait on as the weekly reminder reads it — **counted, never named**, and read by the
/// governance readers alone.
#[tokio::test]
async fn adoption_counts_sign_ins_views_and_who_the_checklists_wait_on_without_naming_anyone() {
    let app = App::new("adoption").await;
    app.published("release").await;
    let project = fixtures::project(&app.db, "Ledger", now())
        .await
        .expect("project");
    let repository = fixtures::repository(&app.db, "https://git.example/ledger.git", "ledger")
        .await
        .expect("repo");
    fixtures::file_in_project(&app.db, true, repository, project)
        .await
        .expect("filed");
    vectispire_storage::settings::put(&app.db, "target_visibility", "assigned")
        .await
        .expect("partitioned");
    let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
    // A plain account that last signed in long ago, a developer that never did and chose the full view.
    let absent = users::insert(&app.db, "absentee", None, Role::User, &hash, false, now())
        .await
        .expect("absentee");
    let developer = users::insert(&app.db, "devin", None, Role::Developer, &hash, false, now())
        .await
        .expect("developer");
    fixtures::execute(
        &app.db,
        &format!("update t_user set view_mode = 'normal' where id = {developer}"),
    )
    .await
    .expect("chose the full view");
    fixtures::execute(
        &app.db,
        "insert into t_audit_log (id, description, operation_type, resource_id, timestamp, user_id) \
         values ('00000000-0000-0000-0000-00000000a001', 'Login succeeded', 'LOGIN_SUCCESS', 'absentee', \
         '2026-08-01 10:00:00', 'absentee')",
    )
    .await
    .expect("an old sign-in");
    let user = fixtures::scalar(&app.db, "select id from t_user where username = 'user'")
        .await
        .expect("id");
    for (account, email) in [
        (user, "user@example.test"),
        (absent, "absentee@example.test"),
    ] {
        fixtures::grant(&app.db, Some(account), None, "repository", repository)
            .await
            .expect("grant");
        fixtures::execute(
            &app.db,
            &format!("update t_user set email = '{email}' where id = {account}"),
        )
        .await
        .expect("an address to remind");
    }
    let opened = app
        .call(
            Method::POST,
            &format!("/api/v1/projects/{project}/checklists"),
            &app.lead,
            Some(json!({"template": "release", "version": 1})),
        )
        .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    for (profile, account) in [("SECURITY%20OFFICER", user), ("DEVELOPMENT%20LEAD", absent)] {
        let linked = app
            .call(
                Method::PUT,
                &format!("/api/v1/projects/{project}/checklists/contacts/{profile}"),
                &app.lead,
                Some(json!({"accountId": account})),
            )
            .await;
        assert_eq!(linked.status, StatusCode::OK, "{}", linked.body);
    }
    // A second project whose security officer never signed in: three people waited on, two of them absent —
    // not one of each, which would read the same counted either way.
    let quiet = users::insert(&app.db, "quiet", None, Role::User, &hash, false, now())
        .await
        .expect("quiet");
    fixtures::execute(
        &app.db,
        &format!("update t_user set email = 'quiet@example.test' where id = {quiet}"),
    )
    .await
    .expect("an address to remind");
    let payroll = fixtures::project(&app.db, "Payroll", now())
        .await
        .expect("project");
    let payroll_repository =
        fixtures::repository(&app.db, "https://git.example/payroll.git", "payroll")
            .await
            .expect("repo");
    fixtures::file_in_project(&app.db, true, payroll_repository, payroll)
        .await
        .expect("filed");
    fixtures::grant(&app.db, Some(quiet), None, "repository", payroll_repository)
        .await
        .expect("grant");
    let opened = app
        .call(
            Method::POST,
            &format!("/api/v1/projects/{payroll}/checklists"),
            &app.lead,
            Some(json!({"template": "release", "version": 1})),
        )
        .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    let linked = app
        .call(
            Method::PUT,
            &format!("/api/v1/projects/{payroll}/checklists/contacts/SECURITY%20OFFICER"),
            &app.lead,
            Some(json!({"accountId": quiet})),
        )
        .await;
    assert_eq!(linked.status, StatusCode::OK, "{}", linked.body);

    let read = app
        .call(Method::GET, "/api/v1/adoption", &app.ciso, None)
        .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let role = |name: &str| {
        read.body["roles"]
            .as_array()
            .expect("roles")
            .iter()
            .find(|r| r["role"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("{name} listed: {}", read.body))
    };
    let counts = |accounts: u64, signed_in: u64, simplified: u64, switched: u64| json!({"accounts": accounts, "signedIn": signed_in, "simplified": simplified, "switched": switched});
    let without_role = |mut row: Value| {
        row.as_object_mut().expect("a row").remove("role");
        row
    };
    assert_eq!(read.body["windowDays"], 30);
    assert_eq!(without_role(role("ADMIN")), counts(2, 2, 0, 0));
    assert_eq!(without_role(role("CISO")), counts(1, 1, 0, 0));
    assert_eq!(
        without_role(role("USER")),
        counts(3, 1, 3, 0),
        "a sign-in older than the window does not count; never having chosen is the role's view"
    );
    assert_eq!(
        without_role(role("DEVELOPER")),
        counts(1, 0, 0, 1),
        "the full view chosen against the role's own is a switch"
    );
    assert_eq!(without_role(role("SECURITY_CHAMPION")), counts(0, 0, 0, 0));
    assert_eq!(read.body["checklists"]["waitedOn"], 3, "{}", read.body);
    assert_eq!(
        read.body["checklists"]["waitedOnAbsent"], 2,
        "{}",
        read.body
    );
    assert_eq!(read.body["checklists"]["lines"], 7, "{}", read.body);
    assert_eq!(
        read.body["checklists"]["unreachedProfiles"], 1,
        "Payroll's development lead is linked to nobody: {}",
        read.body
    );
    let text = read.body.to_string();
    for name in ["absentee", "devin", "quiet", "user@example.test", "lead"] {
        assert!(!text.contains(name), "{name} named: {text}");
    }

    assert_eq!(
        app.call(Method::GET, "/api/v1/adoption", &app.auditor, None)
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        app.call(Method::GET, "/api/v1/adoption", &app.user, None)
            .await
            .status,
        StatusCode::FORBIDDEN,
        "a plain account reads no governance"
    );
    assert_eq!(
        app.send(Method::GET, "/api/v1/adoption", None, None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

/// A package of the JVM's workbook: its layout, a proof asked of its first line and a rule on its second.
fn package(first: &str, second: &str) -> Value {
    let workbook = book(jvm::WORKBOOK_BASE64);
    json!({
        "schemaVersion": "1.0",
        "slug": "packaged",
        "name": "Packaged checklist",
        "label": "1.1",
        "workbook": {
            "fileName": "packaged.xlsx",
            "sha256": vectispire_kernel::digest::sha256_hex(&workbook),
            "base64": jvm::WORKBOOK_BASE64,
        },
        "layout": App::layout(),
        "evidence": [{"itemKey": first, "evidenceKind": "file", "evidenceValidityMonths": 12}],
        "rules": [{"itemKey": second, "rule": {"kind": "dependency_analysis", "maxAgeDays": 8, "requireSchedule": true}}]
    })
}

#[tokio::test]
async fn a_package_installs_a_draft_with_its_layout_proofs_and_rules_or_nothing_at_all() {
    let app = App::new("packages").await;
    let path = "/api/v1/checklist-packages";
    // The keys the layout reads, taken from a template imported by hand: a package names lines as a
    // version shows them.
    let by_hand = app.published("by-hand").await;
    let first = by_hand["items"][0]["itemKey"].as_str().expect("key");
    let second = by_hand["items"][1]["itemKey"].as_str().expect("key");

    // Who may: what the template's own writes ask.
    let anonymous = app
        .send(
            Method::POST,
            path,
            None,
            Some((
                "application/json",
                package(first, second).to_string().into_bytes(),
            )),
        )
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    for token in [&app.user, &app.auditor] {
        let refused = app
            .call(Method::POST, path, token, Some(package(first, second)))
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
    }

    // Refused whole: a rule on a line the workbook does not have, a workbook that is not the one
    // stated, a layout that reads another sheet — and no draft is left behind by any of them.
    let unknown = app
        .call(
            Method::POST,
            path,
            &app.lead,
            Some(package(first, "text:nope")),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST, "{}", unknown.body);
    assert!(
        unknown
            .detail()
            .contains("\"rules\" name the line \"text:nope\""),
        "{}",
        unknown.detail()
    );
    let mut other_file = package(first, second);
    other_file["workbook"]["sha256"] = json!("0".repeat(64));
    let mismatch = app
        .call(Method::POST, path, &app.lead, Some(other_file))
        .await;
    assert_eq!(mismatch.status, StatusCode::BAD_REQUEST);
    assert!(
        mismatch.detail().contains("written for another file"),
        "{}",
        mismatch.detail()
    );
    let mut other_sheet = package(first, second);
    other_sheet["layout"]["sheet"] = json!("Values");
    let unread = app
        .call(Method::POST, path, &app.lead, Some(other_sheet))
        .await;
    assert_eq!(unread.status, StatusCode::BAD_REQUEST, "{}", unread.body);
    let absent = app
        .call(
            Method::GET,
            "/api/v1/checklist-templates/packaged",
            &app.auditor,
            None,
        )
        .await;
    assert_eq!(absent.status, StatusCode::NOT_FOUND, "{}", absent.body);
    let typed = app
        .send(
            Method::POST,
            path,
            Some(&app.lead),
            Some((
                "text/plain",
                package(first, second).to_string().into_bytes(),
            )),
        )
        .await;
    assert_eq!(typed.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Installed: one call, and nothing left to state by hand.
    let imported = app.audited("CHECKLIST_TEMPLATE_IMPORTED").await;
    let installed = app
        .call(Method::POST, path, &app.lead, Some(package(first, second)))
        .await;
    assert_eq!(installed.status, StatusCode::CREATED, "{}", installed.body);
    let version = &installed.body["version"];
    assert_eq!(installed.body["templateName"], "Packaged checklist");
    assert_eq!(version["status"], "draft");
    assert_eq!(version["label"], "1.1");
    assert_eq!(version["hasLayout"], true);
    assert_eq!(version["itemCount"], 5);
    // One write, not four edits: the draft was never there without its lines.
    assert_eq!(version["revision"], 1);
    let items = installed.body["items"].as_array().expect("items");
    assert_eq!(
        (
            &items[0]["evidenceKind"],
            &items[0]["evidenceValidityMonths"]
        ),
        (&json!("file"), &json!(12))
    );
    assert_eq!(items[0]["boundRule"], Value::Null);
    assert_eq!(items[1]["boundRule"]["kind"], "dependency_analysis");
    assert_eq!(items[1]["evidenceKind"], "none");
    // The same four entries a person's four gestures leave: an auditor reads one history, not two.
    assert_eq!(
        app.audited("CHECKLIST_TEMPLATE_IMPORTED").await,
        imported + 1
    );
    assert_eq!(app.audited("CHECKLIST_TEMPLATE_EVIDENCE_SET").await, 1);
    assert_eq!(app.audited("CHECKLIST_TEMPLATE_RULES_BOUND").await, 1);

    // One draft at a time, as an upload.
    let again = app
        .call(Method::POST, path, &app.lead, Some(package(first, second)))
        .await;
    assert_eq!(
        (again.status, again.code()),
        (StatusCode::CONFLICT, "checklist-template-has-draft")
    );

    // It publishes nothing: four-eyes still stands between the installer and the projects.
    let publish = "/api/v1/checklist-templates/packaged/versions/1/publish";
    let own = app
        .call(
            Method::POST,
            publish,
            &app.lead,
            Some(json!({"revision": 1})),
        )
        .await;
    assert_eq!(
        (own.status, own.code()),
        (StatusCode::CONFLICT, "checklist-four-eyes")
    );
    let published = app
        .call(
            Method::POST,
            publish,
            &app.ciso,
            Some(json!({"revision": 1})),
        )
        .await;
    assert_eq!(published.status, StatusCode::OK, "{}", published.body);
    assert_eq!(published.body["version"]["status"], "published");
}
