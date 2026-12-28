//! Decision 0051 beyond its workbooks, against a real server (`VECTISPIRE_TEST_DB_URL`) and a model that is
//! a socket of 127.0.0.1 written by hand ([`common::FakeServer`]) — no provider is ever called:
//!
//! - **a model suggests, a person answers**: a suggestion is stored apart, never counted as an answer, and
//!   becomes one only when a person writes it — the person its author, the answer naming the suggestion;
//! - **absent, never empty** (0007): a model that fails or answers what does not parse gives the chapter no
//!   suggestion and the request says so; a chapter with no excerpts is never sent;
//! - **through the pinned door only**: a model the guard refuses is never reached;
//! - the signed document names the model and the prompt behind an answer written from a suggestion, and
//!   nothing a person did not write; the progress view and the evidence bundle; two templates open side by
//!   side on one project, and an opening carrying answers from the other template.
//!
//! Fails without the URL.

#![expect(clippy::panic, clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tower::ServiceExt as _;
use vectispire_domain::asvs_excerpts::{AsvsExcerpts, ChapterExcerpts, Excerpt};
use vectispire_domain::checklists::document_zip;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::Instant;
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::{Database, fixtures, settings, users};

mod common;
use common::{Answer, FakeServer, Seen};

const PASSWORD: &str = "a long enough passphrase";
const XLSX: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
/// The level-1 workbook's lines.
const L1: u64 = 70;
const L2: u64 = 253;

fn now() -> Instant {
    Instant::utc(2026, 12, 14, 10, 0, 0).expect("instant")
}

fn published(level: u8) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../../../docs-site/assets/asvs/asvs-5.0.0-L{level}.xlsx"
    ));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

struct Reply {
    status: StatusCode,
    body: Value,
    bytes: Vec<u8>,
}

impl Reply {
    fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or("")
    }
}

struct App {
    router: Router,
    state: AppState,
    db: Database,
    lead: String,
    ciso: String,
    user: String,
    user_id: i64,
    auditor: String,
}

impl App {
    async fn new(name: &str) -> Self {
        Self::with_outbound(name, None).await
    }

    /// `reserved`: a port on the loopback the guard refuses as one of Vectispire's own endpoints — a model
    /// listening there is reachable, and only a call through the guarded door is kept from it.
    async fn with_outbound(name: &str, reserved: Option<u16>) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_suggestions_{name}"))
            .await
            .expect("a fresh database");
        // An ENCRYPTION_KEY: excerpts and exchanges are sealed, the sign-off and the bundles signed.
        let key = {
            use base64::Engine as _;
            vectispire_crypto::EncryptionKey::derive(
                &base64::engine::general_purpose::STANDARD.encode([5_u8; 32]),
            )
            .expect("key")
        };
        let mut builder = AppState::builder(db.clone(), Clock::fixed(now()), vec![key]);
        if let Some(port) = reserved {
            builder = builder.outbound(vectispire_server::outbound::Outbound::new(
                vectispire_server::outbound::OutboundSettings {
                    reserved: vectispire_domain::outbound::of_datasource(&format!(
                        "jdbc:mysql://127.0.0.1:{port}/vectispire"
                    ))
                    .expect("reserved"),
                    git_hosts: vectispire_domain::git_hosts::GitHostAllowlist::default(),
                },
                Arc::new(vectispire_domain::outbound::NoResolution),
            ));
        }
        let state = builder.build().expect("state");
        let router = router(state.clone(), None)
            .layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        let mut user_id = 0;
        for (account, role) in [
            ("lead", Role::Admin),
            ("ciso", Role::Ciso),
            ("user", Role::User),
            ("auditor", Role::Auditor),
        ] {
            let id = users::insert(&db, account, None, role, &hash, false, now())
                .await
                .expect("account");
            if account == "user" {
                user_id = id;
            }
        }
        let mut app = Self {
            router,
            state,
            db,
            lead: String::new(),
            ciso: String::new(),
            user: String::new(),
            user_id,
            auditor: String::new(),
        };
        app.lead = app.login("lead").await;
        app.ciso = app.login("ciso").await;
        app.user = app.login("user").await;
        app.auditor = app.login("auditor").await;
        app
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

    async fn ok(&self, method: Method, path: &str, token: &str, body: Option<Value>) -> Value {
        let reply = self.call(method, path, token, body).await;
        assert!(
            reply.status.is_success(),
            "{path}: {} {}",
            reply.status,
            reply.body
        );
        reply.body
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
        fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        reply.body["token"].as_str().expect("token").to_owned()
    }

    async fn setting(&self, key: &str, value: &str) {
        settings::put(&self.db, key, value).await.expect("setting");
    }

    async fn scalar(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("scalar")
    }

    /// An ASVS workbook imported under `slug`, confirmed and published by somebody else.
    async fn asvs(&self, slug: &str, level: u8, size: u64) {
        let base = format!("/api/v1/checklist-templates/{slug}/versions/1");
        let imported = self
            .send(
                Method::POST,
                &format!("/api/v1/checklist-templates/{slug}/versions"),
                Some(&self.lead),
                Some((XLSX, published(level))),
            )
            .await;
        assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.body);
        self.ok(
            Method::PUT,
            &format!("{base}/layout?revision=1"),
            &self.lead,
            Some(json!({
                "sheet": format!("ASVS 5.0.0 L{level}"),
                "columns": {"id": "A", "domain": "B", "objective": "C", "control": "D", "answer": "E", "comment": "F", "kpi": "G"},
                "firstItemRow": 2,
                "lastItemRow": size + 1,
                "answers": {"yes": "Yes", "no": "No", "notApplicable": "Not applicable"}
            })),
        )
        .await;
        self.ok(
            Method::POST,
            &format!("{base}/publish"),
            &self.ciso,
            Some(json!({"revision": 2})),
        )
        .await;
    }

    /// A project of one repository, the user granted all of it.
    async fn project(&self) -> (i64, i64) {
        let project = fixtures::project(&self.db, "Ledger", now())
            .await
            .expect("project");
        let repository = fixtures::repository(&self.db, "https://git.example/ledger.git", "ledger")
            .await
            .expect("repo");
        fixtures::file_in_project(&self.db, true, repository, project)
            .await
            .expect("filed");
        (project, repository)
    }

    async fn edition(&self, base: &str, revision: i64) -> i64 {
        self.ok(Method::GET, &format!("{base}/{revision}"), &self.user, None)
            .await["checklist"]["edition"]
            .as_i64()
            .expect("edition")
    }

    /// The item id of `requirement` (`V8.2.1`) in a revision's lines.
    async fn item(&self, base: &str, revision: i64, requirement: &str) -> i64 {
        let view = self
            .ok(Method::GET, &format!("{base}/{revision}"), &self.user, None)
            .await;
        view["lines"]
            .as_array()
            .expect("lines")
            .iter()
            .find(|l| l["itemKey"] == format!("id:{requirement}"))
            .unwrap_or_else(|| panic!("{requirement}"))["itemId"]
            .as_i64()
            .expect("id")
    }

    /// The request's view once it is no longer running.
    async fn settled(&self, base: &str, revision: i64, request: i64) -> Value {
        for _ in 0..200 {
            let view = self
                .ok(
                    Method::GET,
                    &format!("{base}/{revision}/suggestions"),
                    &self.user,
                    None,
                )
                .await;
            let found = view["requests"]
                .as_array()
                .expect("requests")
                .iter()
                .find(|r| r["id"] == request)
                .cloned()
                .expect("the request");
            if found["status"] != "running" {
                return view;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        panic!("request {request} still running");
    }

    async fn audited(&self, operation: &str) -> i64 {
        self.scalar(&format!(
            "select count(*) from t_audit_log where operation_type = '{operation}'"
        ))
        .await
    }
}

/// The source a scan of `repository` read for chapter V8 — kept as a completed scan keeps it.
async fn excerpts_kept(app: &App, repository: i64) -> i64 {
    fixtures::scan(&app.db, repository, "completed", now())
        .await
        .expect("scan");
    let scan = app
        .scalar(&format!(
            "select max(id) from t_scan where repo_id = {repository}"
        ))
        .await;
    let excerpts = AsvsExcerpts {
        chapters: vec![ChapterExcerpts {
            chapter: "V8".into(),
            excerpts: vec![Excerpt {
                path: "src/routes.rs".into(),
                start_line: 10,
                end_line: 13,
                text:
                    "fn read(user: User) {\n    require_visible(&user, target)?;\n    Ok(view)\n}"
                        .into(),
            }],
            truncated: false,
        }],
        truncated: false,
    };
    vectispire_server::checklists::suggestions::keep_excerpts(
        &app.state, scan, repository, &excerpts,
    )
    .await;
    scan
}

/// What the fake model answers for chapter V8: a supported YES (its quote is in the excerpt), a NO whose
/// quote is invented (unsupported), an UNDETERMINED, and a line nobody asked about.
const V8_ANSWER: &str = r#"{"suggestions":[
 {"requirement":"V8.2.1","value":"YES","rationale":"Every read checks the target's visibility.","citations":[{"source":"R1","path":"src/routes.rs","startLine":11,"endLine":11,"quote":"require_visible(&user, target)?;"}]},
 {"requirement":"V8.2.2","value":"NO","rationale":"No owner check.","citations":[{"source":"R1","path":"src/routes.rs","startLine":11,"endLine":11,"quote":"check_owner(user)"}]},
 {"requirement":"V8.3.1","value":"UNDETERMINED","rationale":"Not shown.","citations":[]},
 {"requirement":"V99.1.1","value":"YES"}
],"suspicious":[]}"#;

/// An Ollama answering `/api/chat` with what `content` gives for the request's chapter, and `/api/tags`.
async fn model(content: impl Fn(&str) -> Answer + Send + Sync + 'static) -> FakeServer {
    FakeServer::start(move |seen: &Seen| match seen.target.as_str() {
        "/api/chat" => {
            let body: Value = serde_json::from_str(&seen.body).unwrap_or(Value::Null);
            let user = body["messages"][1]["content"].as_str().unwrap_or("");
            content(user)
        }
        "/api/tags" => Answer::json(
            200,
            json!({"models": [{"name": "local-model", "digest": "sha256:abc123"}]}),
        ),
        _ => Answer::json(404, json!({})),
    })
    .await
}

fn chat(content: &str) -> Answer {
    Answer::json(
        200,
        json!({"model": "local-model", "message": {"role": "assistant", "content": content}}),
    )
}

fn chats(server: &FakeServer) -> Vec<Value> {
    server
        .requests()
        .into_iter()
        .filter(|s| s.target == "/api/chat")
        .map(|s| serde_json::from_str(&s.body).expect("json"))
        .collect()
}

fn line(view: &Value, item: i64) -> &Value {
    view["lines"]
        .as_array()
        .expect("lines")
        .iter()
        .find(|l| l["itemId"] == item)
        .unwrap_or_else(|| panic!("no suggestion for item {item}: {view}"))
}

fn entry(zip: &[u8], name: &str) -> Vec<u8> {
    document_zip::entries(zip)
        .expect("a zip")
        .into_iter()
        .find(|(n, _)| n == name)
        .unwrap_or_else(|| panic!("{name} missing"))
        .1
}

fn names(zip: &[u8]) -> Vec<String> {
    document_zip::entries(zip)
        .expect("a zip")
        .into_iter()
        .map(|(n, _)| n)
        .collect()
}

#[tokio::test]
async fn a_model_suggests_a_person_answers_and_the_signed_document_says_which_was_which() {
    let app = App::new("suggest").await;
    app.asvs("asvs-5-l1", 1, L1).await;
    let (project, repository) = app.project().await;
    let base = format!("/api/v1/projects/{project}/checklists");
    let opened = app
        .call(
            Method::POST,
            &base,
            &app.user,
            Some(json!({"template": "asvs-5-l1", "version": 1})),
        )
        .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);

    // Off by default: nothing to ask, and asking is refused — never a silent empty run.
    let view = app
        .ok(
            Method::GET,
            &format!("{base}/1/suggestions"),
            &app.user,
            None,
        )
        .await;
    assert_eq!(view["available"], false);
    assert_eq!(view["excerptsRequested"], false);
    let v8 = view["chapters"]
        .as_array()
        .expect("chapters")
        .iter()
        .find(|c| c["chapter"] == "V8")
        .cloned()
        .expect("V8 offered");
    assert_eq!(
        (v8["lines"].clone(), v8["excerpts"].clone()),
        (json!(4), json!(false))
    );
    let ask = json!({"chapters": ["V8"]});
    let off = app
        .call(
            Method::POST,
            &format!("{base}/1/suggestion-requests"),
            &app.user,
            Some(ask.clone()),
        )
        .await;
    assert_eq!(
        (off.status, off.code()),
        (StatusCode::CONFLICT, "checklist-suggestions-off"),
        "{}",
        off.body
    );

    let fake = model(|user| {
        if user.contains("V8.2.1") {
            chat(V8_ANSWER)
        } else if user.contains("V13.") {
            Answer::json(500, json!({"error": "out of memory"}))
        } else {
            chat("I think everything is fine.")
        }
    })
    .await;
    app.setting("checklist_ai_suggestions", "true").await;
    app.setting("ai_review_ollama_url", &fake.origin()).await;
    app.setting("ai_review_model", "local-model").await;

    // The project asks its scans for excerpts: a writer's act, audited; an auditor may not.
    let refused = app
        .call(
            Method::PUT,
            &format!("{base}/excerpts"),
            &app.auditor,
            Some(json!({"enabled": true})),
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let excerpts = app
        .ok(
            Method::PUT,
            &format!("{base}/excerpts"),
            &app.user,
            Some(json!({"enabled": true})),
        )
        .await;
    assert_eq!(excerpts, json!({"enabled": true}));
    assert_eq!(app.audited("CHECKLIST_EXCERPTS_CHANGED").await, 1);

    // No excerpt read yet: the chapter is not sent at all.
    let first = app
        .call(
            Method::POST,
            &format!("{base}/1/suggestion-requests"),
            &app.user,
            Some(ask.clone()),
        )
        .await;
    assert_eq!(first.status, StatusCode::ACCEPTED, "{}", first.body);
    let first_id = first.body["id"].as_i64().expect("id");
    let view = app.settled(&base, 1, first_id).await;
    let request = &view["requests"][0];
    assert_eq!(request["outcomes"]["V8"]["outcome"], "no-excerpts");
    assert_eq!(request["status"], "completed");
    assert!(chats(&fake).is_empty(), "nothing was sent");
    assert_eq!(view["lines"], json!([]));

    // Excerpts kept from a scan; asked again — and an auditor may not ask.
    let scan = excerpts_kept(&app, repository).await;
    let auditor = app
        .call(
            Method::POST,
            &format!("{base}/1/suggestion-requests"),
            &app.auditor,
            Some(ask.clone()),
        )
        .await;
    assert_eq!(auditor.status, StatusCode::FORBIDDEN);
    let second = app
        .call(
            Method::POST,
            &format!("{base}/1/suggestion-requests"),
            &app.user,
            Some(json!({"chapters": ["v8", "V13", "V1"]})),
        )
        .await;
    assert_eq!(second.status, StatusCode::ACCEPTED, "{}", second.body);
    let second_id = second.body["id"].as_i64().expect("id");
    assert_eq!(second.body["chapters"], json!(["V1", "V8", "V13"]));
    let view = app.settled(&base, 1, second_id).await;
    let request = view["requests"]
        .as_array()
        .expect("requests")
        .iter()
        .find(|r| r["id"] == second_id)
        .cloned()
        .expect("request");
    assert_eq!(request["sources"][0]["scanId"], scan);
    assert_eq!(request["sources"][0]["label"], "R1");
    assert_eq!(request["modelIdentity"], "local-model@sha256:abc123");
    assert_eq!(request["outcomes"]["V8"]["outcome"], "suggested");
    assert_eq!(request["outcomes"]["V8"]["suggestions"], 3);
    // V1 and V13 had no excerpt either: never sent, never failed.
    assert_eq!(request["outcomes"]["V1"]["outcome"], "no-excerpts");
    assert_eq!(request["outcomes"]["V13"]["outcome"], "no-excerpts");

    // What crossed the door: the fixed parameters, the excerpt as data, the delimiter discipline.
    let sent = chats(&fake);
    assert_eq!(sent.len(), 1, "one chapter sent");
    assert_eq!(sent[0]["options"]["temperature"], 0.0);
    assert_eq!(sent[0]["options"]["seed"], 51);
    let user_message = sent[0]["messages"][1]["content"].as_str().expect("user");
    assert!(user_message.contains("require_visible(&user, target)?;"));
    assert!(user_message.contains("V8.2.1"));
    assert!(
        !user_message.contains("id:V8"),
        "the model sees the ASVS identifier"
    );

    let yes_item = app.item(&base, 1, "V8.2.1").await;
    let no_item = app.item(&base, 1, "V8.2.2").await;
    let undetermined_item = app.item(&base, 1, "V8.3.1").await;
    let yes = line(&view, yes_item).clone();
    assert_eq!(
        (
            yes["value"].clone(),
            yes["support"].clone(),
            yes["model"].clone()
        ),
        (json!("YES"), json!("supported"), json!("local-model"))
    );
    assert_eq!(yes["citations"][0]["repositoryId"], repository);
    assert_eq!(yes["citations"][0]["path"], "src/routes.rs");
    let no = line(&view, no_item).clone();
    assert_eq!(
        (
            no["support"].clone(),
            no["citationsOffered"].clone(),
            no["citationsKept"].clone()
        ),
        (json!("unsupported"), json!(1), json!(0))
    );
    assert_eq!(line(&view, undetermined_item)["value"], "UNDETERMINED");

    // **A suggestion is not an answer**: every line still unanswered, the revision not ready to submit.
    let revision = app
        .ok(Method::GET, &format!("{base}/1"), &app.user, None)
        .await;
    assert!(
        revision["lines"]
            .as_array()
            .expect("lines")
            .iter()
            .all(|l| l["answer"].is_null()),
        "a suggestion was counted as an answer"
    );
    assert_eq!(revision["readyToSubmit"], false);
    assert_eq!(
        app.scalar("select count(*) from t_checklist_answer").await,
        0,
        "no answer row written by a model"
    );

    // A second request while one runs is refused; here none runs, so a new one would be accepted — but
    // a submitted revision is never suggested on (checked below).

    // Accepted as suggested: the person's answer, naming the suggestion.
    let yes_id = yes["id"].as_i64().expect("id");
    let edition = app.edition(&base, 1).await;
    let accepted = app
        .call(
            Method::POST,
            &format!("{base}/1/items/{yes_item}/answers"),
            &app.user,
            Some(json!({"value": "yes", "comment": "Every read checks the target's visibility.", "edition": edition, "suggestionId": yes_id})),
        )
        .await;
    assert_eq!(accepted.status, StatusCode::CREATED, "{}", accepted.body);
    let revision = app
        .ok(Method::GET, &format!("{base}/1"), &app.user, None)
        .await;
    let answered = revision["lines"]
        .as_array()
        .expect("lines")
        .iter()
        .find(|l| l["itemId"] == yes_item)
        .expect("line")["answer"]
        .clone();
    assert_eq!(answered["answeredBy"], "user");
    assert_eq!(answered["suggestionId"], yes_id);
    let audit = fixtures::texts(
        &app.db,
        "select description from t_audit_log where operation_type = 'CHECKLIST_ANSWERED'",
    )
    .await
    .expect("audit");
    assert!(
        audit
            .iter()
            .any(|d| d.contains("from the model's suggestion") && d.contains("unchanged")),
        "{audit:?}"
    );

    // An unsupported suggestion is never taken as it is; with the person's own reason it may be.
    let no_id = no["id"].as_i64().expect("id");
    let edition = app.edition(&base, 1).await;
    let as_is = app
        .call(
            Method::POST,
            &format!("{base}/1/items/{no_item}/answers"),
            &app.user,
            Some(json!({"value": "no", "comment": "No owner check.", "edition": edition, "suggestionId": no_id})),
        )
        .await;
    assert_eq!(
        (as_is.status, as_is.code()),
        (StatusCode::CONFLICT, "checklist-suggestion-unsupported"),
        "{}",
        as_is.body
    );
    // A suggestion of another line is not this line's: 404.
    let elsewhere = app
        .call(
            Method::POST,
            &format!("{base}/1/items/{undetermined_item}/answers"),
            &app.user,
            Some(json!({"value": "no", "comment": "mine", "edition": edition, "suggestionId": no_id})),
        )
        .await;
    assert_eq!(
        elsewhere.status,
        StatusCode::NOT_FOUND,
        "{}",
        elsewhere.body
    );
    let edited = app
        .call(
            Method::POST,
            &format!("{base}/1/items/{no_item}/answers"),
            &app.user,
            Some(json!({"value": "no", "comment": "Reviewed: handlers skip the owner check on export.", "edition": edition, "suggestionId": no_id})),
        )
        .await;
    assert_eq!(edited.status, StatusCode::CREATED, "{}", edited.body);

    // Dismissed: kept, attributed, once; and then never answered from.
    let undetermined_id = line(&view, undetermined_item)["id"].as_i64().expect("id");
    let dismissal = format!("{base}/1/suggestions/{undetermined_id}/dismissal");
    let auditor = app.call(Method::POST, &dismissal, &app.auditor, None).await;
    assert_eq!(auditor.status, StatusCode::FORBIDDEN);
    let dismissed = app.ok(Method::POST, &dismissal, &app.user, None).await;
    assert_eq!(line(&dismissed, undetermined_item)["dismissedBy"], "user");
    let again = app.call(Method::POST, &dismissal, &app.user, None).await;
    assert_eq!(
        (again.status, again.code()),
        (StatusCode::CONFLICT, "checklist-suggestion-dismissed")
    );
    let edition = app.edition(&base, 1).await;
    let from_dismissed = app
        .call(
            Method::POST,
            &format!("{base}/1/items/{undetermined_item}/answers"),
            &app.user,
            Some(json!({"value": "not_applicable", "comment": "mine", "edition": edition, "suggestionId": undetermined_id})),
        )
        .await;
    assert_eq!(from_dismissed.status, StatusCode::CONFLICT);
    assert_eq!(app.audited("CHECKLIST_SUGGESTION_DISMISSED").await, 1);

    // The exchange, signed, to a reader of the whole project: what was sent and what came back.
    let exchange = app
        .call(
            Method::GET,
            &format!("{base}/1/suggestion-requests/{second_id}/exchange"),
            &app.auditor,
            None,
        )
        .await;
    assert_eq!(exchange.status, StatusCode::OK, "{}", exchange.body);
    let listed = names(&exchange.bytes);
    assert!(
        listed.contains(&format!("request-{second_id}-V8.json")),
        "{listed:?}"
    );
    assert!(listed.contains(&"manifest.json.sig".to_owned()));
    let kept: Value = serde_json::from_slice(&entry(
        &exchange.bytes,
        &format!("request-{second_id}-V8.json"),
    ))
    .expect("json");
    assert!(
        kept.to_string().contains("check_owner(user)"),
        "the dropped citation is kept for a reviewer"
    );
    assert_eq!(
        app.audited("CHECKLIST_SUGGESTION_EXCHANGE_EXPORTED").await,
        1
    );
    // Sealed at rest: the source quoted is nowhere in the clear.
    let stored = fixtures::texts(
        &app.db,
        "select sealed from t_checklist_suggestion_exchange",
    )
    .await
    .expect("sealed");
    assert!(!stored.is_empty());
    assert!(stored.iter().all(|s| !s.contains("require_visible")));

    // Every other line answered by the person, submitted, signed off by the CISO.
    let lines = app
        .ok(Method::GET, &format!("{base}/1"), &app.user, None)
        .await["lines"]
        .clone();
    for l in lines.as_array().expect("lines") {
        if !l["answer"].is_null() {
            continue;
        }
        let item = l["itemId"].as_i64().expect("id");
        let edition = app.edition(&base, 1).await;
        let answered = app
            .call(
                Method::POST,
                &format!("{base}/1/items/{item}/answers"),
                &app.user,
                Some(json!({"value": "yes", "edition": edition})),
            )
            .await;
        assert_eq!(answered.status, StatusCode::CREATED, "{}", answered.body);
    }
    let edition = app.edition(&base, 1).await;
    app.ok(
        Method::POST,
        &format!("{base}/1/submission"),
        &app.user,
        Some(json!({"edition": edition})),
    )
    .await;
    // A submitted revision is not suggested on.
    let submitted = app
        .call(
            Method::POST,
            &format!("{base}/1/suggestion-requests"),
            &app.user,
            Some(ask.clone()),
        )
        .await;
    assert_eq!(
        (submitted.status, submitted.code()),
        (StatusCode::CONFLICT, "checklist-not-draft"),
        "{}",
        submitted.body
    );
    let edition = app.edition(&base, 1).await;
    app.ok(
        Method::POST,
        &format!("{base}/1/sign-off"),
        &app.ciso,
        Some(json!({"edition": edition})),
    )
    .await;

    // The signed statement names the model behind the two answers written from suggestions — and
    // nothing on any other line: the dismissed suggestion and the line answered without one are the
    // person's alone.
    let document = app
        .call(
            Method::GET,
            &format!("{base}/1/document"),
            &app.auditor,
            None,
        )
        .await;
    assert_eq!(document.status, StatusCode::OK, "{}", document.body);
    let statement: Value =
        serde_json::from_slice(&entry(&document.bytes, "checklist.json")).expect("statement");
    let suggested: Vec<&Value> = statement["lines"]
        .as_array()
        .expect("lines")
        .iter()
        .filter(|l| !l["answer"]["suggested"].is_null())
        .collect();
    assert_eq!(
        suggested.len(),
        2,
        "only the answers a person wrote from a suggestion"
    );
    let kept = suggested
        .iter()
        .find(|l| l["itemId"] == yes_item)
        .expect("the accepted line");
    let provenance = &kept["answer"]["suggested"];
    assert_eq!(provenance["model"], "local-model");
    assert_eq!(provenance["modelIdentity"], "local-model@sha256:abc123");
    assert_eq!(provenance["asSuggested"], true);
    assert_eq!(
        provenance["promptVersion"],
        vectispire_domain::checklists::suggestions::prompt_version()
    );
    assert_eq!(
        provenance["exchangeSha256"],
        request["outcomes"]["V8"]["exchangeSha256"]
    );
    assert_eq!(kept["answer"]["answeredBy"], "user");
    let edited_line = suggested
        .iter()
        .find(|l| l["itemId"] == no_item)
        .expect("the edited line");
    assert_eq!(edited_line["answer"]["suggested"]["asSuggested"], false);
    let undetermined_line = statement["lines"]
        .as_array()
        .expect("lines")
        .iter()
        .find(|l| l["itemId"] == undetermined_item)
        .expect("line");
    assert!(undetermined_line["answer"]["suggested"].is_null());
    assert_eq!(undetermined_line["answer"]["value"], "yes");

    // The progress view counts answers by who gave them, and how the person stood to the model.
    let progress = app
        .ok(Method::GET, &format!("{base}/progress"), &app.auditor, None)
        .await;
    assert_eq!(progress["templateSlug"], "asvs-5-l1");
    let revision = &progress["revisions"][0];
    assert_eq!(revision["status"], "signed_off");
    let v8 = revision["domains"]
        .as_array()
        .expect("domains")
        .iter()
        .find(|d| d["domain"].as_str().is_some_and(|d| d.starts_with("V8 ")))
        .expect("V8");
    assert_eq!(v8["lines"], 4);
    assert_eq!(v8["yes"]["suggestion"], 1, "{v8}");
    assert_eq!(v8["no"]["suggestion"], 1, "{v8}");
    assert_eq!(v8["agreement"]["suggested"], 3, "{v8}");
    assert_eq!(v8["agreement"]["acceptedUnchanged"], 1, "{v8}");
    assert_eq!(v8["agreement"]["acceptedWithOtherComment"], 1, "{v8}");
    assert_eq!(v8["agreement"]["answeredOtherwise"], 1, "{v8}");

    // The bundle: the signed document as stored, the measurements, a signed manifest — the exchanges
    // only when asked for.
    let bundle = app
        .call(Method::GET, &format!("{base}/1/bundle"), &app.auditor, None)
        .await;
    assert_eq!(bundle.status, StatusCode::OK, "{}", bundle.body);
    let listed = names(&bundle.bytes);
    for expected in [
        "document/checklist.xlsx",
        "document/checklist.json",
        "measurements.json",
        "manifest.json",
        "manifest.json.sig",
    ] {
        assert!(
            listed.iter().any(|n| n == expected),
            "{expected}: {listed:?}"
        );
    }
    assert!(!listed.iter().any(|n| n.starts_with("exchanges/")));
    assert_eq!(
        entry(&bundle.bytes, "document/checklist.json"),
        entry(&document.bytes, "checklist.json"),
        "the document as signed"
    );
    let manifest: Value =
        serde_json::from_slice(&entry(&bundle.bytes, "manifest.json")).expect("manifest");
    for file in manifest["files"].as_array().expect("files") {
        let path = file["path"].as_str().expect("path");
        assert_eq!(
            file["sha256"].as_str().expect("sha"),
            vectispire_kernel::digest::sha256_hex(entry(&bundle.bytes, path)),
            "{path}"
        );
    }
    let with = app
        .call(
            Method::GET,
            &format!("{base}/1/bundle?exchanges=true"),
            &app.auditor,
            None,
        )
        .await;
    assert!(
        names(&with.bytes)
            .iter()
            .any(|n| n.starts_with("exchanges/"))
    );
    assert_eq!(app.audited("CHECKLIST_BUNDLE_EXPORTED").await, 2);

    // A reader who sees only part of the project reads none of it: 404, never 403.
    app.setting("target_visibility", "assigned").await;
    for path in [
        format!("{base}/1/suggestions"),
        format!("{base}/progress"),
        format!("{base}/1/bundle"),
        format!("{base}/1/suggestion-requests/{second_id}/exchange"),
    ] {
        let hidden = app.call(Method::GET, &path, &app.user, None).await;
        assert_eq!(hidden.status, StatusCode::NOT_FOUND, "{path}");
    }
    let _ = app.user_id;
}

/// A request read as ended may be followed by another at once: the project's guard is released with the
/// status that ends the run, not when its task returns. Held through the run's closing audit entry, it
/// refused with 409 a request asked in that gap (CI, PostgreSQL 17) — widened here, deterministically, by
/// holding the audit chain's lock so that entry waits while the row already says completed.
#[tokio::test]
async fn a_request_read_as_ended_is_followed_by_another_at_once() {
    let app = App::new("ended").await;
    app.asvs("asvs-5-l1", 1, L1).await;
    let (project, _) = app.project().await;
    let base = format!("/api/v1/projects/{project}/checklists");
    let opened = app
        .call(
            Method::POST,
            &base,
            &app.user,
            Some(json!({"template": "asvs-5-l1", "version": 1})),
        )
        .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    let fake = model(|_| chat("I think everything is fine.")).await;
    app.setting("checklist_ai_suggestions", "true").await;
    app.setting("ai_review_ollama_url", &fake.origin()).await;
    app.setting("ai_review_model", "local-model").await;
    let asked = format!("{base}/1/suggestion-requests");
    let ask = json!({"chapters": ["V8"]});

    // The lane held: the run waits before its first step, so the chain's lock is taken before it ends.
    let lane = app.state.work.owasp_reports.lane().await;
    let first = app
        .call(Method::POST, &asked, &app.user, Some(ask.clone()))
        .await;
    assert_eq!(first.status, StatusCode::ACCEPTED, "{}", first.body);
    let first_id = first.body["id"].as_i64().expect("id");
    let chain = fixtures::held_statement(
        &app.db,
        "select id from t_audit_chain_head where id = 1 for update",
    )
    .await
    .expect("the chain's lock");
    drop(lane);
    let view = app.settled(&base, 1, first_id).await;
    let request = view["requests"]
        .as_array()
        .expect("requests")
        .iter()
        .find(|r| r["id"] == first_id)
        .cloned()
        .expect("request");
    assert_eq!(request["status"], "completed");
    assert_eq!(
        app.audited("CHECKLIST_SUGGESTIONS_COMPLETED").await,
        0,
        "the run's closing entry waits on the chain"
    );

    // Asked again at once: accepted, and waiting on the chain for its own entry alongside the first run's.
    let (again, ()) = tokio::join!(
        app.call(Method::POST, &asked, &app.user, Some(ask.clone())),
        async {
            for _ in 0..200 {
                if fixtures::lock_waits(&app.db).await.expect("lock waits") >= 2 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
            chain.commit().await.expect("commit");
        }
    );
    assert_eq!(again.status, StatusCode::ACCEPTED, "{}", again.body);
    let again_id = again.body["id"].as_i64().expect("id");
    let view = app.settled(&base, 1, again_id).await;
    let request = view["requests"]
        .as_array()
        .expect("requests")
        .iter()
        .find(|r| r["id"] == again_id)
        .cloned()
        .expect("request");
    assert_eq!(request["status"], "completed");
}

#[tokio::test]
async fn a_model_that_fails_answers_nothing_and_one_the_guard_refuses_is_never_reached() {
    // A model that would answer well, on a port the guard reserves: any call not through the door reaches it.
    let forbidden = model(|_| chat(V8_ANSWER)).await;
    let app = App::with_outbound("fails", Some(forbidden.port)).await;
    app.asvs("asvs-5-l1", 1, L1).await;
    let (project, repository) = app.project().await;
    let base = format!("/api/v1/projects/{project}/checklists");
    let opened = app
        .call(
            Method::POST,
            &base,
            &app.user,
            Some(json!({"template": "asvs-5-l1", "version": 1})),
        )
        .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{}", opened.body);
    excerpts_kept(&app, repository).await;
    let answers = Arc::new(Mutex::new(vec![
        Answer::json(500, json!({"error": "out of memory"})),
        chat("All requirements look fine to me."),
        chat(r#"{"answers": []}"#),
    ]));
    let queue = Arc::clone(&answers);
    let fake = model(move |_| {
        let mut queue = queue.lock().expect("lock");
        if queue.is_empty() {
            chat(V8_ANSWER)
        } else {
            queue.remove(0)
        }
    })
    .await;
    app.setting("checklist_ai_suggestions", "true").await;
    app.setting("ai_review_ollama_url", &fake.origin()).await;
    app.setting("ai_review_model", "local-model").await;

    // A 500, prose, JSON of another shape: each chapter failed, no suggestion stored, the error said.
    for expected in ["HTTP 500", "not JSON", "no \"suggestions\" array"] {
        let asked = app
            .call(
                Method::POST,
                &format!("{base}/1/suggestion-requests"),
                &app.user,
                Some(json!({"chapters": ["V8"]})),
            )
            .await;
        assert_eq!(asked.status, StatusCode::ACCEPTED, "{}", asked.body);
        let id = asked.body["id"].as_i64().expect("id");
        let view = app.settled(&base, 1, id).await;
        let request = view["requests"]
            .as_array()
            .expect("requests")
            .iter()
            .find(|r| r["id"] == id)
            .cloned()
            .expect("request");
        let outcome = &request["outcomes"]["V8"];
        assert_eq!(outcome["outcome"], "failed", "{request}");
        assert_eq!(outcome["suggestions"], 0);
        assert!(
            outcome["error"]
                .as_str()
                .is_some_and(|e| e.contains(expected)),
            "{expected}: {outcome}"
        );
        assert_eq!(
            view["lines"],
            json!([]),
            "a failed model is no suggestion, never an empty one"
        );
    }
    assert_eq!(
        app.scalar("select count(*) from t_checklist_suggestion")
            .await,
        0
    );
    assert_eq!(
        app.scalar("select count(*) from t_checklist_answer").await,
        0
    );

    // A public address while the provider must be internal: refused by the guard, nothing sent.
    let before = chats(&fake).len();
    app.setting("ai_review_ollama_url", "http://1.1.1.1:11434")
        .await;
    let asked = app
        .call(
            Method::POST,
            &format!("{base}/1/suggestion-requests"),
            &app.user,
            Some(json!({"chapters": ["V8"]})),
        )
        .await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{}", asked.body);
    let id = asked.body["id"].as_i64().expect("id");
    let view = app.settled(&base, 1, id).await;
    let request = view["requests"]
        .as_array()
        .expect("requests")
        .iter()
        .find(|r| r["id"] == id)
        .cloned()
        .expect("request");
    assert_eq!(request["outcomes"]["V8"]["outcome"], "failed", "{request}");
    assert!(
        request["outcomes"]["V8"]["error"]
            .as_str()
            .is_some_and(|e| e.contains("refused") || e.contains("internal")),
        "{request}"
    );
    assert_eq!(chats(&fake).len(), before);

    // A model listening, reachable, but on an endpoint the guard reserves: refused, and never reached.
    app.setting("ai_review_ollama_url", &forbidden.origin())
        .await;
    let asked = app
        .call(
            Method::POST,
            &format!("{base}/1/suggestion-requests"),
            &app.user,
            Some(json!({"chapters": ["V8"]})),
        )
        .await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{}", asked.body);
    let id = asked.body["id"].as_i64().expect("id");
    let view = app.settled(&base, 1, id).await;
    let request = view["requests"]
        .as_array()
        .expect("requests")
        .iter()
        .find(|r| r["id"] == id)
        .cloned()
        .expect("request");
    assert_eq!(request["outcomes"]["V8"]["outcome"], "failed", "{request}");
    assert!(
        forbidden.requests().is_empty(),
        "the reserved model was reached"
    );
    assert_eq!(
        app.scalar("select count(*) from t_checklist_suggestion")
            .await,
        0
    );

    // The provider's integration switched off: suggestions are off, whatever the setting says.
    app.setting("ai_review_ollama_url", &fake.origin()).await;
    fixtures::execute(
        &app.db,
        "update t_integration set enabled = false where integration_key = 'ai.ollama'",
    )
    .await
    .expect("disabled");
    let off = app
        .call(
            Method::POST,
            &format!("{base}/1/suggestion-requests"),
            &app.user,
            Some(json!({"chapters": ["V8"]})),
        )
        .await;
    assert_eq!(
        (off.status, off.code()),
        (StatusCode::CONFLICT, "checklist-suggestions-off")
    );

    // A request still running when its instance stopped is interrupted by the housekeeping, a day on.
    fixtures::execute(
        &app.db,
        "update t_checklist_suggestion_request set status = 'running', requested_at = '2026-12-12 10:00:00', completed_at = null where id = (select m from (select max(id) as m from t_checklist_suggestion_request) x)",
    )
    .await
    .expect("running");
    assert_eq!(
        vectispire_server::housekeeping::interrupt_abandoned_suggestions(&app.state).await,
        1
    );
    // An exchange past its retention goes; none is behind a signed answer here.
    app.setting("checklist_suggestion_retention_days", "1")
        .await;
    let exchanges = app
        .scalar("select count(*) from t_checklist_suggestion_exchange")
        .await;
    assert!(exchanges > 0);
    fixtures::execute(
        &app.db,
        "update t_checklist_suggestion_request set completed_at = '2026-12-01 10:00:00'",
    )
    .await
    .expect("aged");
    assert_eq!(
        vectispire_server::housekeeping::purge_suggestion_exchanges(&app.state).await,
        u64::try_from(exchanges).expect("count")
    );
}

#[tokio::test]
async fn two_templates_stay_open_side_by_side_and_one_opens_from_the_other() {
    let app = App::new("templates").await;
    app.asvs("asvs-5-l1", 1, L1).await;
    app.asvs("asvs-5-l2", 2, L2).await;
    let (project, _) = app.project().await;
    let base = format!("/api/v1/projects/{project}/checklists");
    let l1 = app
        .call(
            Method::POST,
            &base,
            &app.user,
            Some(json!({"template": "asvs-5-l1", "version": 1})),
        )
        .await;
    assert_eq!(l1.status, StatusCode::CREATED, "{}", l1.body);
    // One line of L1 answered, that L2 also holds.
    let item = app.item(&base, 1, "V8.2.1").await;
    let edition = app.edition(&base, 1).await;
    let answered = app
        .call(
            Method::POST,
            &format!("{base}/1/items/{item}/answers"),
            &app.user,
            Some(json!({"value": "yes", "comment": "checked", "edition": edition})),
        )
        .await;
    assert_eq!(answered.status, StatusCode::CREATED, "{}", answered.body);

    // A second open revision of the same template is refused; of another template, it opens beside it —
    // here carrying the answers of the first.
    let again = app
        .call(
            Method::POST,
            &base,
            &app.user,
            Some(json!({"template": "asvs-5-l1", "version": 1})),
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
    let l2 = app
        .call(
            Method::POST,
            &base,
            &app.user,
            Some(json!({"template": "asvs-5-l2", "version": 1, "carryFrom": "asvs-5-l1"})),
        )
        .await;
    assert_eq!(l2.status, StatusCode::CREATED, "{}", l2.body);
    assert_eq!(l2.body["checklist"]["revision"], 2);
    let carried = l2.body["lines"]
        .as_array()
        .expect("lines")
        .iter()
        .find(|l| l["itemKey"] == "id:V8.2.1")
        .expect("V8.2.1 in L2")["answer"]
        .clone();
    assert_eq!(carried["value"], "yes", "{carried}");
    // The requirement's text is the same in both levels: carried as current, by the person who opened.
    assert_eq!(carried["needsConfirmation"], false, "{carried}");
    assert_eq!(carried["carriedBy"], "user", "{carried}");
    // The first template's revision is still open.
    let first = app
        .ok(Method::GET, &format!("{base}/1"), &app.user, None)
        .await;
    assert_eq!(first["checklist"]["status"], "draft");

    // The context names each template's newest revision; the progress view asks which.
    let context = app
        .ok(Method::GET, &format!("{base}/context"), &app.user, None)
        .await;
    let templates: Vec<(String, i64)> = context["templates"]
        .as_array()
        .expect("templates")
        .iter()
        .map(|t| {
            (
                t["templateSlug"].as_str().expect("slug").to_owned(),
                t["revision"].as_i64().expect("revision"),
            )
        })
        .collect();
    assert_eq!(
        templates,
        [("asvs-5-l1".to_owned(), 1), ("asvs-5-l2".to_owned(), 2)]
    );
    let ambiguous = app
        .call(Method::GET, &format!("{base}/progress"), &app.user, None)
        .await;
    assert_eq!(
        ambiguous.status,
        StatusCode::BAD_REQUEST,
        "{}",
        ambiguous.body
    );
    let progress = app
        .ok(
            Method::GET,
            &format!("{base}/progress?template=asvs-5-l2"),
            &app.user,
            None,
        )
        .await;
    assert_eq!(
        progress["revisions"][0]["carriedFrom"]["templateSlug"],
        "asvs-5-l1"
    );
    let absent = app
        .call(
            Method::GET,
            &format!("{base}/progress?template=nothing"),
            &app.user,
            None,
        )
        .await;
    assert_eq!(absent.status, StatusCode::NOT_FOUND);

    // carryFrom only opens a template's first revision.
    let carry_again = app
        .call(
            Method::POST,
            &base,
            &app.user,
            Some(json!({"template": "asvs-5-l2", "version": 1, "carryFrom": "asvs-5-l1"})),
        )
        .await;
    assert!(carry_again.status.is_client_error(), "{}", carry_again.body);
}
