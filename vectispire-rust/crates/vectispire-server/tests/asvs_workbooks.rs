//! The OWASP ASVS 5.0.0 workbooks (decision 0051 §1) through the template routes, as they are published
//! under `docs-site/assets/asvs/` and attached to the release: imported, proposed, confirmed with the two
//! columns the importer names (the id in A, the level in G as the KPI) and the three answer words, then
//! published by somebody else — which renders the workbook once, so a cell the sign-off could not write
//! refuses it here rather than at a project's first signature. Against a real server
//! (`VECTISPIRE_TEST_DB_URL`); fails without it.
//!
//! Line by line, against OWASP's own export, the reading is `vectispire-domain`'s `tests/asvs_workbooks.rs`.

#![allow(clippy::panic, clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::SocketAddr;
use tower::ServiceExt as _;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::Instant;
use vectispire_server::clock::Clock;
use vectispire_server::{AppState, router};
use vectispire_storage::{Database, fixtures, users};

const PASSWORD: &str = "a long enough passphrase";
const XLSX: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
/// Requirements per level, cumulative.
const SIZES: [u64; 3] = [70, 253, 345];

fn now() -> Instant {
    Instant::utc(2026, 12, 13, 10, 0, 0).expect("instant")
}

fn published(level: u8) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../../../docs-site/assets/asvs/asvs-5.0.0-L{level}.xlsx"
    ));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

struct App {
    router: Router,
    db: Database,
}

impl App {
    async fn new() -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, "vectispire_rust_asvs_workbooks")
            .await
            .expect("a fresh database");
        let state = AppState::builder(db.clone(), Clock::fixed(now()), Vec::new())
            .build()
            .expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 7], 4242))));
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        for (account, role) in [("lead", Role::Admin), ("ciso", Role::Ciso)] {
            users::insert(&db, account, None, role, &hash, false, now())
                .await
                .expect("account");
        }
        Self { router, db }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<(&str, Vec<u8>)>,
    ) -> (StatusCode, Value) {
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
            .to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn call(&self, method: Method, path: &str, token: &str, body: Option<Value>) -> Value {
        let (status, reply) = self
            .send(
                method,
                path,
                Some(token),
                body.map(|b| ("application/json", b.to_string().into_bytes())),
            )
            .await;
        assert!(status.is_success(), "{path}: {status} {reply}");
        reply
    }

    async fn login(&self, name: &str) -> String {
        let (status, reply) = self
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
        assert_eq!(status, StatusCode::OK, "{reply}");
        fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        reply["token"].as_str().expect("token").to_owned()
    }
}

#[tokio::test]
async fn each_asvs_workbook_is_imported_confirmed_and_published_as_it_is_released() {
    let app = App::new().await;
    let lead = app.login("lead").await;
    let ciso = app.login("ciso").await;

    for (level, size) in (1_u8..=3).zip(SIZES) {
        let slug = format!("asvs-5-l{level}");
        let base = format!("/api/v1/checklist-templates/{slug}/versions/1");
        let (status, imported) = app
            .send(
                Method::POST,
                &format!("/api/v1/checklist-templates/{slug}/versions"),
                Some(&lead),
                Some((XLSX, published(level))),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "L{level}: {imported}");

        let preview = app
            .call(Method::GET, &format!("{base}/preview"), &lead, None)
            .await;
        let proposal = &preview["proposal"];
        let sheet = format!("ASVS 5.0.0 L{level}");
        assert_eq!(proposal["sheet"], sheet.as_str());
        assert_eq!(proposal["firstItemRow"], 2);
        assert_eq!(proposal["lastItemRow"], size + 1);
        assert_eq!(
            proposal["columns"],
            json!({"domain": "B", "objective": "C", "control": "D", "answer": "E", "comment": "F"})
        );
        assert_eq!(
            proposal["answerValues"],
            json!(["Yes", "No", "Not applicable"])
        );

        let confirmed = app
            .call(
                Method::PUT,
                &format!("{base}/layout?revision=1"),
                &lead,
                Some(json!({
                    "sheet": sheet,
                    "columns": {"id": "A", "domain": "B", "objective": "C", "control": "D", "answer": "E", "comment": "F", "kpi": "G"},
                    "firstItemRow": 2,
                    "lastItemRow": size + 1,
                    "answers": {"yes": "Yes", "no": "No", "notApplicable": "Not applicable"}
                })),
            )
            .await;
        let items = confirmed["items"].as_array().expect("items");
        assert_eq!(items.len() as u64, size, "L{level}");
        assert_eq!(confirmed["version"]["offersNotApplicable"], true);
        let first = &items[0];
        let expected_first = if level == 1 { "V1.2.1" } else { "V1.1.1" };
        assert_eq!(first["itemKey"], format!("id:{expected_first}"));
        assert_eq!(first["domain"], "V1 Encoding and Sanitization");
        let last = items.last().expect("a last item");
        let expected_last = ["V15.3.1", "V17.3.2", "V17.3.2"][usize::from(level - 1)];
        assert_eq!(last["itemKey"], format!("id:{expected_last}"));
        // Every line carries its own level, at most the workbook's.
        for item in items {
            let kpi = item["kpi"].as_str().expect("kpi");
            let at: u8 = kpi
                .strip_prefix("ASVS level ")
                .and_then(|l| l.parse().ok())
                .unwrap_or_else(|| panic!("L{level}: {kpi}"));
            assert!((1..=level).contains(&at), "L{level}: {item}");
        }

        // Rendered once on publication: no cell the sign-off writes is one the workbook needs.
        let publication = app
            .call(
                Method::POST,
                &format!("{base}/publish"),
                &ciso,
                Some(json!({"revision": 2})),
            )
            .await;
        assert_eq!(publication["version"]["status"], "published", "L{level}");
    }
}
