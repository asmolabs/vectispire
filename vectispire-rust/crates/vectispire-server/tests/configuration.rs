//! The configuration modules against a real server (`VECTISPIRE_TEST_DB_URL`, MySQL or PostgreSQL): the
//! settings and their credentials, the rule sets, the scanner and report plugins' registries, the
//! licences — Java's `SettingsAdministrationService`, `RuleSetAdministrationService`, `PluginService`,
//! `ReportPluginService` and `LicenseGovernanceService` refusals and effects, carried. Fails without the
//! URL: a suite that skips itself reports green having checked nothing.

#![expect(clippy::expect_used, clippy::too_many_lines)]

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tower::ServiceExt as _;
use vectispire_crypto::EncryptionKey;
use vectispire_domain::outbound::Resolver;
use vectispire_domain::role::Role;
use vectispire_kernel::instant::Instant;
use vectispire_server::clock::Clock;
use vectispire_server::outbound::{Outbound, OutboundSettings};
use vectispire_server::rule_catalogue::CatalogueSource;
use vectispire_server::{AppState, router};
use vectispire_storage::fixtures;
use vectispire_storage::{Database, settings, users};

const PASSWORD: &str = "a long enough passphrase";

fn now() -> Instant {
    Instant::utc(2026, 9, 26, 10, 0, 0).expect("instant")
}

/// `localhost` is the loopback, every other name nothing: the model endpoint's default is internal.
#[derive(Debug)]
struct Loopback;

impl Resolver for Loopback {
    fn resolve(&self, host: &str) -> Vec<IpAddr> {
        if host.eq_ignore_ascii_case("localhost") {
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
        } else {
            Vec::new()
        }
    }
}

struct App {
    router: Router,
    db: Database,
    key: EncryptionKey,
}

struct Reply {
    status: StatusCode,
    body: Value,
    text: String,
}

impl Reply {
    fn detail(&self) -> &str {
        self.body["detail"].as_str().unwrap_or("")
    }

    fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or("")
    }
}

impl App {
    async fn new(name: &str) -> Self {
        Self::at(name, now()).await
    }

    /// An application whose clock stands at `at`.
    async fn at(name: &str, at: Instant) -> Self {
        Self::built(name, at, None).await
    }

    /// An application reading the rule catalogue's archive from `source` — a server on this machine.
    async fn reading_catalogue(name: &str, source: CatalogueSource) -> Self {
        Self::built(name, now(), Some(source)).await
    }

    async fn built(name: &str, at: Instant, catalogue: Option<CatalogueSource>) -> Self {
        let url = std::env::var("VECTISPIRE_TEST_DB_URL")
            .expect("VECTISPIRE_TEST_DB_URL is not set: this suite runs against a real MySQL or PostgreSQL and fails without one");
        let db = fixtures::migrated_database(&url, &format!("vectispire_rust_config_{name}"))
            .await
            .expect("a fresh database");
        let key =
            EncryptionKey::derive(&base64::engine::general_purpose::STANDARD.encode([7_u8; 32]))
                .expect("key");
        let state = AppState::builder(db.clone(), Clock::fixed(at), vec![key.clone()])
            .outbound(Outbound::new(
                OutboundSettings::default(),
                Arc::new(Loopback),
            ))
            .rule_catalogue(catalogue.unwrap_or_default())
            .build()
            .expect("state");
        let router =
            router(state, None).layer(MockConnectInfo(SocketAddr::from(([10, 0, 0, 9], 4242))));
        Self { router, db, key }
    }

    async fn account(&self, name: &str, role: Role) -> i64 {
        let hash = vectispire_crypto::hash_password_with(PASSWORD, 64, 1, 1).expect("hash");
        users::insert(&self.db, name, None, role, &hash, false, now())
            .await
            .expect("account")
    }

    /// An account of `role` named after it, signed in.
    async fn token(&self, name: &str, role: Role) -> String {
        self.account(name, role).await;
        let reply = self
            .call(
                Method::POST,
                "/api/v1/auth/login",
                None,
                Some(json!({"username": name, "password": PASSWORD})),
            )
            .await;
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "sign-in of {name}: {}",
            reply.text
        );
        // An administrator administers only on a session that proved a second factor (ASVS V6.3.3).
        vectispire_storage::fixtures::second_factor_proved(&self.db, name)
            .await
            .expect("the second factor proved");
        reply.body["token"].as_str().expect("token").to_owned()
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::USER_AGENT, "config-test");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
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
            text: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    async fn get(&self, path: &str, token: &str) -> Reply {
        self.call(Method::GET, path, Some(token), None).await
    }

    async fn post(&self, path: &str, token: &str, body: Value) -> Reply {
        self.call(Method::POST, path, Some(token), Some(body)).await
    }

    async fn put(&self, path: &str, token: &str, body: Value) -> Reply {
        self.call(Method::PUT, path, Some(token), Some(body)).await
    }

    async fn delete(&self, path: &str, token: &str) -> Reply {
        self.call(Method::DELETE, path, Some(token), None).await
    }

    /// The audit entries of one operation, oldest first: (resource, description).
    async fn audited(&self, operation: &str) -> Vec<(String, String)> {
        fixtures::pairs(
            &self.db,
            &format!(
                "select coalesce(resource_id, ''), description from t_audit_log where operation_type = '{operation}'
                  order by `timestamp`, id"
            ),
        )
        .await
        .expect("audit")
    }

    async fn count(&self, sql: &str) -> i64 {
        fixtures::scalar(&self.db, sql).await.expect("count")
    }

    async fn stored(&self, key: &str) -> Option<String> {
        settings::get(&self.db, key).await.expect("setting")
    }

    async fn switch(&self, key: &str, on: bool) {
        fixtures::execute(
            &self.db,
            &format!("update t_integration set enabled = {on} where integration_key = '{key}'"),
        )
        .await
        .expect("switch");
    }

    /// SIEM events of the type `signature` (its constant's name) queued so far.
    async fn siem_events(&self, signature: &str) -> i64 {
        self.count(&format!(
            "select count(*) from t_outbox_message where message_type = 'siem_event' and payload like '%{signature}%'"
        ))
        .await
    }

    /// The SIEM export on, over UDP, so that a signalled entry is queued.
    async fn siem_on(&self, token: &str) {
        settings::put(&self.db, "siem_allow_private_destination", "true")
            .await
            .expect("setting");
        let reply = self
            .put(
                "/api/v1/siem/config",
                token,
                json!({"enabled": true, "protocol": "SYSLOG_UDP", "endpoint": "127.0.0.1:5999", "minSeverity": "LOW"}),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    }
}

mod settings_routes {
    use super::*;

    fn entry<'a>(catalogue: &'a Value, key: &str) -> &'a Value {
        catalogue["settings"]
            .as_array()
            .and_then(|all| all.iter().find(|s| s["key"] == key))
            .expect("the setting")
    }

    #[tokio::test]
    async fn every_account_reads_the_catalogue_and_a_secret_only_reaches_an_administrator() {
        let app = App::new("settings_read").await;
        let user = app.token("user", Role::User).await;
        let admin = app.token("admin", Role::Admin).await;
        settings::put(
            &app.db,
            "notification_webhook_url",
            "https://hooks.example/x",
        )
        .await
        .expect("setting");
        settings::put(&app.db, "ticket_token", "v2:sealed")
            .await
            .expect("setting");
        // S-9: whom alerts reach, the tracker's account and where the code goes to a model are an
        // administrator's to read, like the webhook.
        let administrative = [
            ("notification_mail_to", "soc@example.org"),
            ("ticket_user", "svc-vectispire@example.org"),
            ("ai_review_openai_url", "https://models.internal/v1"),
        ];
        for (key, value) in administrative {
            settings::put(&app.db, key, value).await.expect("setting");
        }

        let read = app.get("/api/v1/settings", &user).await;
        assert_eq!(read.status, StatusCode::OK, "{}", read.text);
        assert_eq!(read.body["settings"].as_array().map(Vec::len), Some(58));
        let url = entry(&read.body, "notification_webhook_url");
        assert_eq!(url["value"], Value::Null);
        assert_eq!(url["configured"], true);
        assert_eq!(url["type"], "text");
        assert_eq!(url["section"], "notifications");
        let sla = entry(&read.body, "sla_high_days");
        assert_eq!(
            (sla["value"].as_str(), sla["default"].as_str()),
            (Some("30"), Some("30"))
        );
        assert_eq!(sla["configured"], false);
        assert_eq!(entry(&read.body, "target_visibility")["governorOnly"], true);
        for (key, value) in administrative {
            let seen = entry(&read.body, key);
            assert_eq!(seen["value"], Value::Null, "{key}: {seen}");
            assert!(
                !read.text.contains(value),
                "{key} reached a user: {}",
                read.text
            );
        }

        let administered = app.get("/api/v1/settings", &admin).await;
        for (key, value) in administrative {
            assert_eq!(entry(&administered.body, key)["value"], value, "{key}");
        }
        assert_eq!(
            entry(&administered.body, "notification_webhook_url")["value"],
            "https://hooks.example/x"
        );
        // A credential leaves for nobody.
        assert_eq!(
            entry(&administered.body, "ticket_token")["value"],
            Value::Null
        );
    }

    #[tokio::test]
    async fn a_security_lead_saves_a_parameter_and_the_save_is_audited_without_a_secret() {
        let app = App::new("settings_save").await;
        let ciso = app.token("ciso", Role::Ciso).await;
        let admin = app.token("admin", Role::Admin).await;
        let user = app.token("user", Role::User).await;

        let refused = app
            .put("/api/v1/settings", &user, json!({"sla_high_days": "10"}))
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text);

        let saved = app
            .put(
                "/api/v1/settings",
                &ciso,
                json!({"sla_high_days": " 10 ", "license_blocklist": "GPL-3.0-only"}),
            )
            .await;
        assert_eq!(saved.status, StatusCode::OK, "{}", saved.text);
        assert_eq!(saved.body, json!({"updated": 2}));
        assert_eq!(app.stored("sla_high_days").await.as_deref(), Some("10"));
        assert_eq!(
            app.audited("SETTING_UPDATED").await,
            vec![(
                "sla_high_days,license_blocklist".to_owned(),
                "sla_high_days = 10; license_blocklist = GPL-3.0-only".to_owned()
            )]
        );

        let url = app
            .put(
                "/api/v1/settings",
                &admin,
                json!({"notification_webhook_url": null}),
            )
            .await;
        assert_eq!(url.status, StatusCode::OK, "{}", url.text);
        // Cleared is stored as empty, not deleted: the default must not come back.
        assert_eq!(
            app.stored("notification_webhook_url").await.as_deref(),
            Some("")
        );
        assert_eq!(
            app.audited("SETTING_UPDATED")
                .await
                .last()
                .map(|(_, d)| d.clone()),
            Some("notification_webhook_url cleared".to_owned())
        );
    }

    #[tokio::test]
    async fn the_governors_rules_and_the_administrators_destinations_are_theirs_alone() {
        let app = App::new("settings_roles").await;
        let ciso = app.token("ciso", Role::Ciso).await;
        let admin = app.token("admin", Role::Admin).await;
        let governor = app.token("governor", Role::Superuser).await;

        let rule = app
            .put(
                "/api/v1/settings",
                &admin,
                json!({"target_visibility": "assigned"}),
            )
            .await;
        assert_eq!(rule.status, StatusCode::FORBIDDEN, "{}", rule.text);
        assert!(
            rule.detail()
                .contains("only a platform governor may change it")
        );
        assert_eq!(app.stored("target_visibility").await, None);

        let destination = app
            .put(
                "/api/v1/settings",
                &ciso,
                json!({"ticket_base_url": "https://jira.example"}),
            )
            .await;
        assert_eq!(
            destination.status,
            StatusCode::FORBIDDEN,
            "{}",
            destination.text
        );
        assert_eq!(app.stored("ticket_base_url").await, None);

        // Nothing written for any of a refused body's members.
        let mixed = app
            .put(
                "/api/v1/settings",
                &ciso,
                json!({"sla_low_days": "5", "ticket_base_url": "https://jira.example"}),
            )
            .await;
        assert_eq!(mixed.status, StatusCode::FORBIDDEN);
        assert_eq!(app.stored("sla_low_days").await, None);

        let governed = app
            .put(
                "/api/v1/settings",
                &governor,
                json!({"target_visibility": "assigned"}),
            )
            .await;
        assert_eq!(governed.status, StatusCode::OK, "{}", governed.text);
        assert_eq!(
            app.stored("target_visibility").await.as_deref(),
            Some("assigned")
        );
    }

    #[tokio::test]
    async fn a_setting_that_governs_security_is_signalled_to_the_siem_and_a_parameter_is_not() {
        let app = App::new("settings_siem").await;
        let admin = app.token("admin", Role::Admin).await;
        app.siem_on(&admin).await;
        let before = app.siem_events("SECURITY_SETTING_CHANGED").await;

        let parameter = app
            .put("/api/v1/settings", &admin, json!({"sla_low_days": "5"}))
            .await;
        assert_eq!(parameter.status, StatusCode::OK, "{}", parameter.text);
        assert_eq!(app.siem_events("SECURITY_SETTING_CHANGED").await, before);

        let relaxed = app
            .put(
                "/api/v1/settings",
                &admin,
                json!({"notification_allow_private_url": "true"}),
            )
            .await;
        assert_eq!(relaxed.status, StatusCode::OK, "{}", relaxed.text);
        assert_eq!(
            app.siem_events("SECURITY_SETTING_CHANGED").await,
            before + 1
        );
    }

    #[tokio::test]
    async fn a_channel_switched_off_is_not_configured_and_nothing_is_written() {
        let app = App::new("settings_channel").await;
        let ciso = app.token("ciso", Role::Ciso).await;
        app.switch("notification.slack", false).await;
        let refused = app
            .put(
                "/api/v1/settings",
                &ciso,
                json!({"sla_low_days": "5", "notification_slack_url": "https://hooks.slack.com/x"}),
            )
            .await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.text);
        assert_eq!(refused.code(), "integration-disabled");
        assert_eq!(refused.body["integration"], "notification.slack");
        assert_eq!(app.stored("sla_low_days").await, None);
        assert_eq!(app.stored("notification_slack_url").await, None);

        app.switch("notification.slack", true).await;
        let saved = app
            .put(
                "/api/v1/settings",
                &ciso,
                json!({"notification_slack_url": "https://hooks.slack.com/x"}),
            )
            .await;
        assert_eq!(saved.status, StatusCode::OK, "{}", saved.text);
    }

    #[tokio::test]
    async fn a_public_model_endpoint_needs_its_acknowledgement_which_the_server_stamps() {
        let app = App::new("settings_ai").await;
        let admin = app.token("admin", Role::Admin).await;
        let public = app
            .put(
                "/api/v1/settings",
                &admin,
                json!({"ai_review_ollama_url": "http://8.8.8.8:11434"}),
            )
            .await;
        assert_eq!(
            public.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            public.text
        );
        assert_eq!(public.code(), "unsafe-url");
        assert!(
            public.detail().starts_with("Ollama URL: "),
            "{}",
            public.detail()
        );
        assert_eq!(app.stored("ai_review_ollama_url").await, None);

        let acknowledged = app
            .put(
                "/api/v1/settings",
                &admin,
                json!({"ai_review_ollama_url": "http://8.8.8.8:11434", "ai_review_allow_remote_url": "true"}),
            )
            .await;
        assert_eq!(acknowledged.status, StatusCode::OK, "{}", acknowledged.text);
        assert_eq!(
            app.stored("ai_review_risk_acknowledged_by")
                .await
                .as_deref(),
            Some("admin")
        );
        assert_eq!(
            app.stored("ai_review_risk_acknowledged_at")
                .await
                .as_deref(),
            Some("2026-09-26T10:00:00Z")
        );

        // Withdrawn: never refused, and the record erased.
        let withdrawn = app
            .put(
                "/api/v1/settings",
                &admin,
                json!({"ai_review_allow_remote_url": "false"}),
            )
            .await;
        assert_eq!(withdrawn.status, StatusCode::OK, "{}", withdrawn.text);
        assert_eq!(
            app.stored("ai_review_risk_acknowledged_by")
                .await
                .as_deref(),
            Some("")
        );
    }

    #[tokio::test]
    async fn semgrep_is_not_a_setting_and_switching_it_off_is_refused_and_audited() {
        let app = App::new("settings_semgrep").await;
        let governor = app.token("governor", Role::Superuser).await;
        // A row Java left, off as it defaulted: nothing serves it.
        settings::put(&app.db, "sast_enabled", "false")
            .await
            .expect("setting");

        let read = app.get("/api/v1/settings", &governor).await;
        assert_eq!(read.status, StatusCode::OK, "{}", read.text);
        let listed = read.body["settings"].as_array().expect("settings");
        assert!(
            listed.iter().all(|s| s["key"] != "sast_enabled"),
            "{listed:?}"
        );
        assert!(listed.iter().all(|s| s["section"] != "source_code"));

        for value in ["false", "true"] {
            let refused = app
                .put(
                    "/api/v1/settings",
                    &governor,
                    json!({"eol_warn_days": "45", "sast_enabled": value}),
                )
                .await;
            assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.text);
            assert_eq!(
                refused.detail(),
                "Semgrep runs on every scan; it cannot be switched off."
            );
        }
        // Nothing written, the neighbour included, and the row left as it was.
        assert_eq!(app.stored("eol_warn_days").await, None);
        assert_eq!(app.stored("sast_enabled").await.as_deref(), Some("false"));
        assert!(app.audited("SETTING_UPDATED").await.is_empty());
        let refusal = (
            "eol_warn_days,sast_enabled".to_owned(),
            "Settings change refused: Semgrep runs on every scan; it cannot be switched off."
                .to_owned(),
        );
        assert_eq!(
            app.audited("SETTING_REFUSED").await,
            [refusal.clone(), refusal]
        );
        assert_eq!(
            app.count(
                "select count(*) from t_audit_log where operation_type = 'SETTING_REFUSED' and user_id = 'governor'"
            )
            .await,
            2
        );
    }

    #[tokio::test]
    async fn the_champion_s_scope_is_the_governor_s_and_needs_a_ciso_or_an_administrator() {
        let app = App::new("settings_champion_scope").await;
        let governor = app.token("governor", Role::Superuser).await;
        let champion = app.token("champion", Role::SecurityChampion).await;
        let narrow = json!({"four_eyes_champion_approves": "developers_only"});

        // Filed under triage, any request until somebody decides otherwise, and a rule: the governor's.
        let read = app.get("/api/v1/settings", &champion).await;
        let scope = entry(&read.body, "four_eyes_champion_approves");
        assert_eq!(
            (
                scope["section"].as_str(),
                scope["value"].as_str(),
                scope["default"].as_str()
            ),
            (Some("triage"), Some("any_request"), Some("any_request")),
            "{scope}"
        );
        assert_eq!(
            (&scope["configured"], &scope["governorOnly"]),
            (&json!(false), &json!(true))
        );

        // Champions alone, however many: every request one of them raised would wait for nobody.
        let stranded = app.put("/api/v1/settings", &governor, narrow.clone()).await;
        assert_eq!(
            stranded.status,
            StatusCode::BAD_REQUEST,
            "{}",
            stranded.text
        );
        assert!(
            stranded
                .detail()
                .starts_with("No active account is an administrator or a CISO"),
            "{}",
            stranded.text
        );
        assert_eq!(app.stored("four_eyes_champion_approves").await, None);

        // With a CISO it is the governor's to switch — and nobody else's, the CISO included.
        let ciso = app.token("ciso", Role::Ciso).await;
        for token in [&ciso, &champion] {
            let refused = app.put("/api/v1/settings", token, narrow.clone()).await;
            assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text);
        }
        let unknown = app
            .put(
                "/api/v1/settings",
                &governor,
                json!({"four_eyes_champion_approves": "champions_too"}),
            )
            .await;
        assert_eq!(unknown.status, StatusCode::BAD_REQUEST, "{}", unknown.text);
        assert_eq!(
            unknown.detail(),
            "Requests a security champion may approve — Expected value: any_request or developers_only or developers_endorsed."
        );
        assert_eq!(app.stored("four_eyes_champion_approves").await, None);
        let saved = app.put("/api/v1/settings", &governor, narrow).await;
        assert_eq!(saved.status, StatusCode::OK, "{}", saved.text);
        assert_eq!(
            app.stored("four_eyes_champion_approves").await.as_deref(),
            Some("developers_only")
        );
        // Audited under the governor's name, like every rule the governor changes.
        assert_eq!(
            app.count(
                "select count(*) from t_audit_log where operation_type = 'SETTING_UPDATED' and user_id = 'governor'"
            )
            .await,
            1
        );
    }

    /// The interface's default language: English until an administrator says otherwise, read by the sign-in
    /// page before anyone is signed in, and one of the languages the interface knows.
    #[tokio::test]
    async fn the_default_language_is_an_administrators_and_the_sign_in_page_reads_it() {
        let app = App::new("settings_default_language").await;
        let admin = app.token("admin", Role::Admin).await;
        let ciso = app.token("ciso", Role::Ciso).await;
        let opening = async || {
            app.call(Method::GET, "/api/v1/auth/methods", None, None)
                .await
                .body["defaultLanguage"]
                .clone()
        };
        assert_eq!(
            opening().await,
            json!("en"),
            "nobody chose: English, as before"
        );
        let read = app.get("/api/v1/settings", &ciso).await;
        let language = entry(&read.body, "default_language");
        assert_eq!(
            (language["section"].as_str(), language["default"].as_str()),
            (Some("interface"), Some("en")),
            "{language}"
        );

        // Every account that never chose reads in it: an administrator's, not a CISO's.
        let refused = app
            .put("/api/v1/settings", &ciso, json!({"default_language": "fr"}))
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text);
        let unknown = app
            .put(
                "/api/v1/settings",
                &admin,
                json!({"default_language": "de"}),
            )
            .await;
        assert_eq!(unknown.status, StatusCode::BAD_REQUEST, "{}", unknown.text);
        assert_eq!(
            unknown.detail(),
            "Default language of the interface — Expected value: en or fr."
        );
        assert_eq!(app.stored("default_language").await, None);

        let saved = app
            .put(
                "/api/v1/settings",
                &admin,
                json!({"default_language": "fr"}),
            )
            .await;
        assert_eq!(saved.status, StatusCode::OK, "{}", saved.text);
        assert_eq!(opening().await, json!("fr"));

        // A word a later version wrote, met after a rollback: the sign-in page still opens, in English.
        vectispire_storage::settings::put(&app.db, "default_language", "de")
            .await
            .expect("a later version's language");
        assert_eq!(opening().await, json!("en"));
    }

    #[tokio::test]
    async fn every_refused_save_is_audited_without_its_value() {
        let app = App::new("settings_refused").await;
        let admin = app.token("admin", Role::Admin).await;
        let ciso = app.token("ciso", Role::Ciso).await;
        let rule = app
            .put(
                "/api/v1/settings",
                &admin,
                json!({"target_visibility": "assigned"}),
            )
            .await;
        assert_eq!(rule.status, StatusCode::FORBIDDEN, "{}", rule.text);
        let secret = app
            .put(
                "/api/v1/settings",
                &ciso,
                json!({"ticket_base_url": "https://jira.example/s3cr3t"}),
            )
            .await;
        assert_eq!(secret.status, StatusCode::FORBIDDEN, "{}", secret.text);
        let audited = app.audited("SETTING_REFUSED").await;
        assert_eq!(
            audited.iter().map(|(r, _)| r.as_str()).collect::<Vec<_>>(),
            ["target_visibility", "ticket_base_url"]
        );
        assert!(
            audited[0]
                .1
                .contains("only a platform governor may change it"),
            "{}",
            audited[0].1
        );
        assert!(
            audited
                .iter()
                .all(|(_, d)| !d.contains("s3cr3t") && !d.contains("assigned"))
        );
    }

    #[tokio::test]
    async fn malformed_bodies_and_values_are_400() {
        let app = App::new("settings_input").await;
        let admin = app.token("admin", Role::Admin).await;
        for (body, detail) in [
            (json!({}), "No setting supplied."),
            (json!({"nope": "1"}), "Unknown setting: \"nope\"."),
            (
                json!({"sla_low_days": 5}),
                "The value of \"sla_low_days\" is a string, or null to clear it.",
            ),
            (
                json!({"sla_low_days": "-5"}),
                "Low: days to remediate — Expected value: a positive integer or zero.",
            ),
            (
                json!({"ticket_token": "t"}),
                "Access token is a credential and is written by its own route, which encrypts it. Setting it here would store it in the clear.",
            ),
        ] {
            let reply = app.put("/api/v1/settings", &admin, body).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.text);
            assert_eq!(reply.detail(), detail);
        }
    }

    #[tokio::test]
    async fn a_credential_is_sealed_never_returned_and_audited_without_its_value() {
        let app = App::new("settings_credentials").await;
        let admin = app.token("admin", Role::Admin).await;
        let ciso = app.token("ciso", Role::Ciso).await;
        let user = app.token("user", Role::User).await;
        app.siem_on(&admin).await;
        let before = app.siem_events("SECURITY_SETTING_CHANGED").await;

        for path in [
            "/api/v1/settings/webhook-secret",
            "/api/v1/settings/ai-openai-key",
            "/api/v1/settings/ticket-webhook-secret",
        ] {
            let refused = app.put(path, &ciso, json!({"secret": "s"})).await;
            assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
            assert_eq!(
                app.get(path, &user).await.body,
                json!({"configured": false}),
                "{path}"
            );
            let saved = app
                .put(path, &admin, json!({"secret": "  hunter2  "}))
                .await;
            assert_eq!(saved.status, StatusCode::OK, "{path}: {}", saved.text);
            assert_eq!(saved.body, json!({"configured": true}));
            assert_eq!(
                app.get(path, &user).await.body,
                json!({"configured": true}),
                "{path}"
            );
        }
        let sealed = app.stored("ticket_webhook_secret").await.expect("stored");
        assert!(sealed.starts_with("v2:"), "{sealed}");
        assert_eq!(
            vectispire_crypto::open(
                &app.key,
                &sealed,
                &vectispire_crypto::Context::ticket_webhook_secret()
            )
            .as_ref()
            .map(vectispire_kernel::secret::Secret::expose),
            Some("hunter2")
        );
        assert_eq!(
            app.siem_events("SECURITY_SETTING_CHANGED").await,
            before + 3
        );
        let audited = app.audited("SETTING_UPDATED").await;
        assert!(audited.iter().all(|(_, d)| !d.contains("hunter2")));
        assert!(
            audited.contains(&(
                "ticket_webhook_secret".to_owned(),
                "Inbound webhook secret stored — the webhook route authenticates its caller."
                    .to_owned()
            ))
        );

        let cleared = app
            .put(
                "/api/v1/settings/ticket-webhook-secret",
                &admin,
                json!({"secret": " "}),
            )
            .await;
        assert_eq!(cleared.body, json!({"configured": false}));
        assert_eq!(
            app.stored("ticket_webhook_secret").await.as_deref(),
            Some("")
        );

        let long = app
            .put(
                "/api/v1/settings/ai-openai-key",
                &admin,
                json!({"secret": "x".repeat(8193)}),
            )
            .await;
        assert_eq!(long.status, StatusCode::BAD_REQUEST);
        assert_eq!(long.detail(), "The API key is longer than 8192 characters.");
    }

    #[tokio::test]
    async fn the_ticket_token_forgets_what_was_known_of_the_previous_one() {
        let app = App::new("settings_token").await;
        let admin = app.token("admin", Role::Admin).await;
        let user = app.token("user", Role::User).await;
        settings::put(&app.db, "ticket_token_refused", "401 2026-09-01T00:00:00Z")
            .await
            .expect("setting");
        settings::put(&app.db, "ticket_provider", "jira")
            .await
            .expect("setting");
        settings::put(&app.db, "ticket_token_expires_on", "2027-01-31")
            .await
            .expect("setting");

        let before = app.get("/api/v1/settings/ticket-token", &user).await;
        assert_eq!(before.status, StatusCode::OK, "{}", before.text);
        assert_eq!(before.body["configured"], false);
        assert_eq!(before.body["refusedStatus"], 401);
        assert_eq!(before.body["state"], "active");
        assert_eq!(before.body["integration"], "tracker.jira");

        let refused = app
            .put(
                "/api/v1/settings/ticket-token",
                &user,
                json!({"token": "t"}),
            )
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        let saved = app
            .put(
                "/api/v1/settings/ticket-token",
                &admin,
                json!({"token": "jira-token"}),
            )
            .await;
        assert_eq!(saved.status, StatusCode::OK, "{}", saved.text);
        assert_eq!(saved.body["configured"], true);
        assert_eq!(saved.body["refusedStatus"], Value::Null);
        assert_eq!(saved.body["expirySource"], "declared");
        assert_eq!(saved.body["expiresAt"], "2027-01-31T00:00:00Z");
        assert_eq!(
            app.stored("ticket_token_refused").await.as_deref(),
            Some("")
        );
        assert_eq!(
            app.get("/api/v1/settings/ticket-token", &user).await.body["configured"],
            true
        );
        assert_eq!(
            app.audited("SETTING_UPDATED").await,
            vec![(
                "ticket_token".to_owned(),
                "Tracker token stored.".to_owned()
            )]
        );

        app.switch("tracker.jira", false).await;
        assert_eq!(
            app.get("/api/v1/settings/ticket-token", &user).await.body["state"],
            "suspended"
        );
    }

    /// The server tests' authority (`tests/common`): a P-256 CA, valid from 2026-12-04 to 2126-11-10.
    const TEST_CA: &str = "-----BEGIN CERTIFICATE-----
MIIBtTCCAVugAwIBAgIUBr9L9NF99NuHUtPpqjILwDDP53owCgYIKoZIzj0EAwIw
JzElMCMGA1UEAwwcVmVjdGlzcGlyZSB0ZXN0IGNvbGxlY3RvciBDQTAgFw0yNjEy
MDQxNjA5NDFaGA8yMTI2MTExMDE2MDk0MVowJzElMCMGA1UEAwwcVmVjdGlzcGly
ZSB0ZXN0IGNvbGxlY3RvciBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFjy
zHrEyPFATsSFZEFmrZ9L5SxHgB8gDzZt4PiZhJcSQu5XywlfJs+HV+wURVpLEdeE
I9Aucg4x3P4gWTOY5ZajYzBhMB0GA1UdDgQWBBSuN4lOBGnavFxVyLuLxJTJ76Dr
5TAfBgNVHSMEGDAWgBSuN4lOBGnavFxVyLuLxJTJ76Dr5TAPBgNVHRMBAf8EBTAD
AQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNIADBFAiEA13PGDpCeGNGc
MpVC/exIQhoo2KI8HbWAOrAU2jJnCrsCIDauUakqTULrp47pdqcBGc2XPW9AXSM5
emOR9QkSkuGj
-----END CERTIFICATE-----";

    #[tokio::test]
    async fn the_tracker_ca_is_read_as_pasted_and_described_and_the_model_test_asks_the_endpoint() {
        // After the test CA's first valid day: a CA is checked current when it is pasted.
        let app = App::at(
            "settings_closed",
            Instant::utc(2026, 12, 8, 10, 0, 0).expect("instant"),
        )
        .await;
        let admin = app.token("admin", Role::Admin).await;
        let ciso = app.token("ciso", Role::Ciso).await;
        let user = app.token("user", Role::User).await;

        assert_eq!(
            app.get("/api/v1/settings/ticket-ca", &ciso).await.status,
            StatusCode::FORBIDDEN
        );
        let none = app.get("/api/v1/settings/ticket-ca", &admin).await;
        assert_eq!(
            none.body,
            json!({"pinned": false, "subject": null, "notAfter": null})
        );
        // A paste that is not a CA: `PinnedCa`'s sentence, a 400, nothing stored.
        let refused = app
            .put(
                "/api/v1/settings",
                &admin,
                json!({"ticket_ca_pem": "-----BEGIN CERTIFICATE-----"}),
            )
            .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.text);
        assert_eq!(
            refused.body["detail"],
            "The tracker CA is not a readable PEM certificate."
        );
        assert_eq!(app.stored("ticket_ca_pem").await, None);
        // A CA: stored trimmed, described by its subject and its earliest expiry; a security setting, audited and
        // signalled as one.
        app.siem_on(&admin).await;
        let before = app.siem_events("SECURITY_SETTING_CHANGED").await;
        let pinned = app
            .put(
                "/api/v1/settings",
                &admin,
                json!({"ticket_ca_pem": format!("\n{TEST_CA}\n")}),
            )
            .await;
        assert_eq!(pinned.status, StatusCode::OK, "{}", pinned.text);
        assert_eq!(app.stored("ticket_ca_pem").await.as_deref(), Some(TEST_CA));
        assert_eq!(
            app.siem_events("SECURITY_SETTING_CHANGED").await,
            before + 1
        );
        assert!(
            app.audited("SETTING_UPDATED")
                .await
                .iter()
                .any(|(_, description)| description.contains("ticket_ca_pem"))
        );
        assert_eq!(
            app.get("/api/v1/settings/ticket-ca", &admin).await.body,
            json!({"pinned": true, "subject": "CN=Vectispire test collector CA",
                   "notAfter": "2126-11-10T16:09:41Z"})
        );
        // A row edited by hand into something unreadable: pinned, and nothing to name — the calls refuse it.
        settings::put(&app.db, "ticket_ca_pem", "-----BEGIN CERTIFICATE-----x")
            .await
            .expect("setting");
        assert_eq!(
            app.get("/api/v1/settings/ticket-ca", &admin).await.body,
            json!({"pinned": true, "subject": null, "notAfter": null})
        );

        assert_eq!(
            app.post("/api/v1/settings/ollama-test", &user, json!({}))
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        app.switch("ai.ollama", false).await;
        let off = app
            .post("/api/v1/settings/ollama-test", &ciso, json!({}))
            .await;
        assert_eq!(
            (off.status, off.code()),
            (StatusCode::CONFLICT, "integration-disabled")
        );
        app.switch("ai.ollama", true).await;
        // Asked as a review would ask it: nothing listens there, which is an answer, not an error; the
        // address is an administrator's to read (`tests/owasp.rs` holds the rest).
        settings::put(&app.db, "ai_review_ollama_url", "http://127.0.0.1:1")
            .await
            .expect("setting");
        let closed = app
            .post("/api/v1/settings/ollama-test", &ciso, json!({}))
            .await;
        assert_eq!(closed.status, StatusCode::OK);
        assert_eq!(closed.body["reachable"], false);
        assert_eq!(closed.body["url"], Value::Null);
    }
}

mod rule_set_routes {
    use super::*;
    use vectispire_storage::fixtures::BacklogIssue;

    fn upload(name: &str, files: &[(&str, &str)]) -> Value {
        json!({
            "name": name,
            "files": files.iter().map(|(n, c)| json!({"name": n, "content": c})).collect::<Vec<_>>(),
        })
    }

    async fn open_sast(app: &App, repository: i64, rule: &str, n: usize) {
        for i in 0..n {
            fixtures::backlog_issue(
                &app.db,
                &BacklogIssue {
                    repository: Some(repository),
                    container: None,
                    fingerprint: &format!("fp-{rule}-{i}"),
                    kind: "sast",
                    severity: Some("high"),
                    identifier: rule,
                    package_name: None,
                    file_path: Some("src/a.py"),
                    owasp_category: None,
                    kev: false,
                    direct: None,
                    epss: None,
                    triage_status: "under_review",
                    state: "open",
                    first_seen_at: now(),
                    last_seen_at: now(),
                    resolved_at: None,
                },
            )
            .await
            .expect("issue");
        }
    }

    #[tokio::test]
    async fn an_upload_is_stored_hashed_and_audited_and_never_activates() {
        let app = App::new("rules_upload").await;
        let auditor = app.token("auditor", Role::Auditor).await;
        let ciso = app.token("ciso", Role::Ciso).await;

        let refused = app
            .post(
                "/api/v1/rule-sets",
                &auditor,
                upload("set", &[("a.yaml", "- id: a\n")]),
            )
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);

        let stored = app
            .post(
                "/api/v1/rule-sets",
                &ciso,
                upload(
                    " Java rules ",
                    &[(
                        "java/sqli.yaml",
                        "rules:\n  - id: java.sqli\n    pattern: x\n",
                    )],
                ),
            )
            .await;
        assert_eq!(stored.status, StatusCode::CREATED, "{}", stored.text);
        // The JVM's hash of the same files (`parity/RuleSets.java`, first case).
        assert_eq!(
            stored.body["contentHash"],
            "89852dc332becdbdd640866585f1f2ec984403c681d78ae76e164624024ed305"
        );
        assert_eq!(
            (
                stored.body["ruleCount"].as_i64(),
                stored.body["fileCount"].as_i64()
            ),
            (Some(1), Some(1))
        );
        let id = stored.body["id"].as_i64().expect("id");
        let files = fixtures::texts(
            &app.db,
            &format!("select files from t_semgrep_rule_set where id = {id}"),
        )
        .await
        .expect("files");
        assert_eq!(
            files,
            vec![
                r#"[{"path":"rule-0001.yaml","originalName":"java/sqli.yaml","content":"rules:\n  - id: java.sqli\n    pattern: x\n"}]"#
            ]
        );

        let listed = app.get("/api/v1/rule-sets", &auditor).await;
        assert_eq!(listed.status, StatusCode::OK, "{}", listed.text);
        assert_eq!(listed.body[0]["name"], "Java rules");
        assert_eq!(listed.body[0]["active"], false);
        assert_eq!(listed.body[0]["sizeBytes"], 40);
        assert_eq!(listed.body[0]["uploadedBy"], "ciso");
        assert_eq!(
            app.audited("RULE_SET_UPLOADED").await,
            vec![(
                id.to_string(),
                "Rule set \"Java rules\" uploaded: 1 files, 1 rules.".to_owned()
            )]
        );
        // The agent's fetch serves it by its hash once active — and the active flag is untouched now.
        assert_eq!(
            app.count("select count(*) from t_semgrep_rule_set where is_active is not null")
                .await,
            0
        );
    }

    #[tokio::test]
    async fn a_malformed_upload_is_refused_in_its_own_words() {
        let app = App::new("rules_refused").await;
        let ciso = app.token("ciso", Role::Ciso).await;
        for (body, detail) in [
            (upload("", &[("a.yaml", "x")]), "A rule set needs a name."),
            (upload("set", &[]), "No file was uploaded."),
            (
                upload("set", &[("readme.md", "x")]),
                "\"readme.md\" is not a YAML file. Semgrep rules are .yaml or .yml.",
            ),
            (upload("set", &[("a.yaml", "")]), "\"a.yaml\" is empty."),
        ] {
            let reply = app.post("/api/v1/rule-sets", &ciso, body).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.text);
            assert_eq!(reply.detail(), detail);
        }
        assert_eq!(
            app.count("select count(*) from t_semgrep_rule_set").await,
            0
        );
    }

    #[tokio::test]
    async fn an_activation_that_resolves_open_issues_is_refused_unless_their_number_is_accepted() {
        let app = App::new("rules_activate").await;
        let ciso = app.token("ciso", Role::Ciso).await;
        let auditor = app.token("auditor", Role::Auditor).await;
        let repository = fixtures::repository(&app.db, "https://git.example/a.git", "a")
            .await
            .expect("repo");
        let first = app
            .post(
                "/api/v1/rule-sets",
                &ciso,
                upload("first", &[("a.yaml", "- id: keep\n- id: gone\n")]),
            )
            .await;
        let first = first.body["id"].as_i64().expect("id");
        let second = app
            .post(
                "/api/v1/rule-sets",
                &ciso,
                upload("second", &[("b.yaml", "- id: keep\n- id: new\n")]),
            )
            .await;
        let second = second.body["id"].as_i64().expect("id");

        // Nothing open yet: activating needs no acceptance.
        let activated = app
            .post(
                &format!("/api/v1/rule-sets/{first}/activate"),
                &ciso,
                json!({"note": " shown nothing "}),
            )
            .await;
        assert_eq!(activated.status, StatusCode::OK, "{}", activated.text);
        assert_eq!(activated.body["id"], first);
        assert_eq!(
            app.count("select count(*) from t_semgrep_rule_set where is_active = true")
                .await,
            1
        );

        open_sast(&app, repository, "gone", 3).await;
        open_sast(&app, repository, "keep", 2).await;
        open_sast(&app, repository, "vectispire.python.eval-on-input", 4).await;

        let impact = app
            .get(&format!("/api/v1/rule-sets/{second}/impact"), &auditor)
            .await;
        assert_eq!(impact.status, StatusCode::OK, "{}", impact.text);
        assert_eq!(
            impact.body,
            json!({"losingIssues": ["gone"], "affectedIssues": 3, "addedRules": 1, "removedRules": 1})
        );

        let refused = app
            .post(
                &format!("/api/v1/rule-sets/{second}/activate"),
                &ciso,
                json!({"acceptLosing": 2}),
            )
            .await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.text);
        assert_eq!(refused.code(), "rule-set-activation-loses-issues");
        assert_eq!(refused.body["affectedIssues"], 3);
        assert_eq!(refused.body["losingIssues"], json!(["gone"]));
        assert!(
            refused
                .detail()
                .contains("You accepted 2; the backlog reads 3 now.")
        );
        // Nothing moved.
        let active = fixtures::texts(
            &app.db,
            "select name from t_semgrep_rule_set where is_active = true",
        )
        .await
        .expect("active");
        assert_eq!(active, vec!["first"]);

        let unbodied = app
            .call(
                Method::POST,
                &format!("/api/v1/rule-sets/{second}/activate"),
                Some(&ciso),
                None,
            )
            .await;
        assert_eq!(unbodied.status, StatusCode::CONFLICT, "{}", unbodied.text);

        let accepted = app
            .post(
                &format!("/api/v1/rule-sets/{second}/activate"),
                &ciso,
                json!({"acceptLosing": 3, "note": "3 issues"}),
            )
            .await;
        assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.text);
        let active = fixtures::texts(
            &app.db,
            "select name from t_semgrep_rule_set where is_active = true",
        )
        .await
        .expect("active");
        assert_eq!(active, vec!["second"]);
        assert_eq!(
            app.audited("RULE_SET_ACTIVATED").await.last().map(|(_, d)| d.clone()),
            Some("Rule set \"second\" activated. Accepted loss: 3 open issue(s), 1 rule(s): gone. 3 issues".to_owned())
        );

        assert_eq!(
            app.post("/api/v1/rule-sets/999/activate", &ciso, json!({}))
                .await
                .status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            app.get("/api/v1/rule-sets/999/impact", &auditor)
                .await
                .status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            app.get("/api/v1/rule-sets/x/impact", &auditor).await.status,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn returning_to_the_bundled_rules_is_refused_like_an_activation() {
        let app = App::new("rules_deactivate").await;
        let ciso = app.token("ciso", Role::Ciso).await;
        let user = app.token("user", Role::User).await;
        let repository = fixtures::repository(&app.db, "https://git.example/a.git", "a")
            .await
            .expect("repo");
        let set = app
            .post(
                "/api/v1/rule-sets",
                &ciso,
                upload("only", &[("a.yaml", "- id: mine\n")]),
            )
            .await;
        let set = set.body["id"].as_i64().expect("id");
        assert_eq!(
            app.post(
                &format!("/api/v1/rule-sets/{set}/activate"),
                &ciso,
                json!({})
            )
            .await
            .status,
            StatusCode::OK
        );
        open_sast(&app, repository, "mine", 2).await;

        assert_eq!(
            app.get("/api/v1/rule-sets/deactivate/impact", &user)
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        let impact = app.get("/api/v1/rule-sets/deactivate/impact", &ciso).await;
        assert_eq!(impact.body["affectedIssues"], 2);

        let refused = app
            .post("/api/v1/rule-sets/deactivate", &ciso, json!({}))
            .await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.text);
        assert!(
            refused
                .detail()
                .starts_with("Returning to the bundled rules resolves 2 open issue(s)")
        );
        assert_eq!(
            app.count("select count(*) from t_semgrep_rule_set where is_active = true")
                .await,
            1
        );

        let done = app
            .post(
                "/api/v1/rule-sets/deactivate",
                &ciso,
                json!({"acceptLosing": 2}),
            )
            .await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.text);
        assert_eq!(done.body, json!({"active": null}));
        assert_eq!(
            app.count("select count(*) from t_semgrep_rule_set where is_active is not null")
                .await,
            0
        );
        assert_eq!(
            app.audited("RULE_SET_DEACTIVATED").await,
            vec![(
                "all".to_owned(),
                "Uploaded rule sets deactivated; scans fall back to the bundled rules. Accepted loss: 2 open issue(s), 1 rule(s): mine.".to_owned()
            )]
        );
    }

    #[tokio::test]
    async fn coverage_reads_the_active_set_and_the_catalogue_is_a_security_leads() {
        let app = App::new("rules_coverage").await;
        let ciso = app.token("ciso", Role::Ciso).await;
        let auditor = app.token("auditor", Role::Auditor).await;
        let user = app.token("user", Role::User).await;
        assert_eq!(
            app.get("/api/v1/rule-sets/coverage", &user).await.status,
            StatusCode::FORBIDDEN
        );
        let bare = app.get("/api/v1/rule-sets/coverage", &auditor).await;
        assert_eq!(bare.status, StatusCode::OK, "{}", bare.text);
        assert_eq!(bare.body["state"], "unconfigured");
        assert_eq!(bare.body["ruleFiles"], 2);

        let set = app
            .post(
                "/api/v1/rule-sets",
                &ciso,
                upload("java", &[("java/a.yaml", "- id: j\n")]),
            )
            .await;
        let set = set.body["id"].as_i64().expect("id");
        app.post(
            &format!("/api/v1/rule-sets/{set}/activate"),
            &ciso,
            json!({}),
        )
        .await;
        let covered = app.get("/api/v1/rule-sets/coverage", &auditor).await;
        assert_eq!(covered.body["state"], "covered");
        assert_eq!(
            covered.body["languagesWithRules"],
            json!(["java", "python"])
        );

        assert_eq!(
            app.get("/api/v1/rule-sets/catalogue", &auditor)
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        // A malformed request is refused before anything is fetched: this application has no upstream to reach.
        assert_eq!(
            app.post("/api/v1/rule-sets/catalogue", &ciso, json!({}))
                .await
                .status,
            StatusCode::BAD_REQUEST
        );
    }
}

/// The upstream catalogue, read from a server on this machine that serves an archive built here as `git
/// archive` writes it — no external network.
mod rule_catalogue_routes {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use vectispire_domain::outbound::Policy;
    use vectispire_domain::scan_evidence::gzip;

    const COMMIT: &str = "f1d2b562b414aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const LICENCE: &str = "GNU LESSER GENERAL PUBLIC LICENSE, with the Commons Clause.";

    /// A vuln rule, an audit rule and a low-confidence one in one file.
    const MIXED: &str = "rules:
- id: py.vuln
  pattern: eval(...)
  metadata:
    subcategory: [vuln]
    confidence: HIGH
- id: py.audit
  pattern: exec(...)
  metadata:
    subcategory: [audit]
- id: py.low
  pattern: pickle.loads(...)
  metadata:
    confidence: LOW
";

    /// A ustar header block, its checksum computed.
    fn header(name: &str, size: usize, kind: u8) -> Vec<u8> {
        let mut block = vec![0_u8; 512];
        block[..name.len()].copy_from_slice(name.as_bytes());
        block[100..108].copy_from_slice(b"0000644\0");
        block[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        block[156] = kind;
        block[257..263].copy_from_slice(b"ustar\0");
        block[263..265].copy_from_slice(b"00");
        block[148..156].copy_from_slice(b"        ");
        let sum: u32 = block.iter().map(|&b| u32::from(b)).sum();
        block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        block
    }

    /// The archive: the commit in a global pax header, then each file under `opengrep-rules-main/`.
    fn archive(commit: &str, files: &[(&str, &str)]) -> Vec<u8> {
        let mut tar = Vec::new();
        let mut entry = |name: &str, kind: u8, content: &[u8]| {
            tar.extend(header(name, content.len(), kind));
            tar.extend_from_slice(content);
            tar.resize(tar.len().div_ceil(512) * 512, 0);
        };
        let record = format!(" comment={commit}\n");
        entry(
            "pax_global_header",
            b'g',
            format!("{}{record}", record.len() + 2).as_bytes(),
        );
        for (path, content) in files {
            entry(
                &format!("opengrep-rules-main/{path}"),
                b'0',
                content.as_bytes(),
            );
        }
        tar.extend(vec![0_u8; 1024]);
        gzip::compress(&tar)
    }

    fn catalogue(commit: &str, licence: &str) -> Vec<u8> {
        archive(
            commit,
            &[
                ("LICENSE", licence),
                ("python/mixed.yaml", MIXED),
                (
                    "java/plain.yaml",
                    "rules:\n- id: java.plain\n  pattern: x\n",
                ),
                (
                    "generic/secrets/gitleaks/aws.yaml",
                    "rules:\n- id: aws\n  pattern: x\n  metadata:\n    confidence: LOW\n",
                ),
                ("README.md", "# not kept"),
            ],
        )
    }

    /// The upstream on this machine: what it serves can change between requests, and it counts them.
    struct Upstream {
        port: u16,
        answer: Arc<Mutex<(u16, Vec<u8>)>>,
        asked: Arc<AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Upstream {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl Upstream {
        async fn serving(body: Vec<u8>) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let port = listener.local_addr().expect("address").port();
            let answer = Arc::new(Mutex::new((200, body)));
            let asked = Arc::new(AtomicUsize::new(0));
            let (served, counted) = (Arc::clone(&answer), Arc::clone(&asked));
            let task = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let mut head = Vec::new();
                    let mut byte = [0_u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                            break;
                        }
                        head.push(byte[0]);
                    }
                    counted.fetch_add(1, Ordering::SeqCst);
                    let (status, body) = served.lock().expect("lock").clone();
                    let reply = format!(
                        "HTTP/1.1 {status} Status\r\ncontent-type: application/x-gzip\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                }
            });
            Self {
                port,
                answer,
                asked,
                task,
            }
        }

        fn source(&self, policy: Policy) -> CatalogueSource {
            CatalogueSource {
                url: format!(
                    "http://127.0.0.1:{}/opengrep-rules/tar.gz/refs/heads/main",
                    self.port
                ),
                policy,
            }
        }

        fn serve(&self, status: u16, body: Vec<u8>) {
            *self.answer.lock().expect("lock") = (status, body);
        }

        fn asked(&self) -> usize {
            self.asked.load(Ordering::SeqCst)
        }
    }

    async fn app(name: &str, upstream: &Upstream) -> App {
        App::reading_catalogue(name, upstream.source(Policy::InternalAllowed)).await
    }

    fn sha256(text: &str) -> String {
        vectispire_kernel::digest::sha256_hex(text.as_bytes())
    }

    fn import(languages: &[&str], licence_sha256: &str) -> Value {
        json!({"commit": COMMIT, "languages": languages, "licence_sha256": licence_sha256})
    }

    #[tokio::test]
    async fn the_preview_states_the_terms_and_the_counts_and_is_kept_ten_minutes() {
        let upstream = Upstream::serving(catalogue(COMMIT, LICENCE)).await;
        let app = app("catalogue_preview", &upstream).await;
        let auditor = app.token("auditor", Role::Auditor).await;
        let ciso = app.token("ciso", Role::Ciso).await;

        assert_eq!(
            app.get("/api/v1/rule-sets/catalogue", &auditor)
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(upstream.asked(), 0, "a refused caller costs no download");
        let preview = app.get("/api/v1/rule-sets/catalogue", &ciso).await;
        assert_eq!(preview.status, StatusCode::OK, "{}", preview.text);
        assert_eq!(
            preview.body,
            json!({
                "upstream": "opengrep/opengrep-rules",
                "commit": COMMIT,
                "licenceName": "LGPL-2.1 with Commons Clause",
                "licence": LICENCE,
                "licence_sha256": sha256(LICENCE),
                "languages": {"generic": 1, "java": 1, "python": 1},
                "categories": {},
                "gitleaksDuplicates": 1,
                "auditRules": {"python": 1},
                "lowConfidenceRules": {"python": 1},
            })
        );
        app.get("/api/v1/rule-sets/catalogue", &ciso).await;
        assert_eq!(upstream.asked(), 1, "the second preview is the first one's");
    }

    #[tokio::test]
    async fn the_import_leaves_out_the_audit_and_low_confidence_rules_and_is_audited() {
        let upstream = Upstream::serving(catalogue(COMMIT, LICENCE)).await;
        let app = app("catalogue_import", &upstream).await;
        let ciso = app.token("ciso", Role::Ciso).await;

        let imported = app
            .post(
                "/api/v1/rule-sets/catalogue",
                &ciso,
                import(&["python", "generic"], &sha256(LICENCE)),
            )
            .await;
        assert_eq!(imported.status, StatusCode::CREATED, "{}", imported.text);
        assert_eq!(
            imported.body["ruleCount"], 1,
            "py.vuln alone: {}",
            imported.text
        );
        assert_eq!(imported.body["fileCount"], 1);
        assert_eq!(imported.body["auditRulesLeftOut"], 1);
        assert_eq!(imported.body["lowConfidenceRulesLeftOut"], 1);
        let id = imported.body["id"].as_i64().expect("id");
        assert_eq!(
            app.audited("RULE_SET_UPLOADED").await,
            vec![(
                id.to_string(),
                format!(
                    "Fetched opengrep/opengrep-rules at commit {COMMIT}: 1 rules. Licence LGPL-2.1 with Commons Clause accepted, sha256 {}. gitleaks duplicates left out. 1 audit rules left out. 1 low-confidence rules left out. Languages: generic, python.",
                    sha256(LICENCE)
                )
                .chars()
                .take(255)
                .collect::<String>()
            )]
        );
        // Stored beside the uploads, never activated, the upstream path kept as the file's name.
        let listed = app.get("/api/v1/rule-sets", &ciso).await;
        assert_eq!(
            listed.body[0]["name"],
            "opengrep/opengrep-rules@f1d2b562b414 (generic, python)"
        );
        assert_eq!(listed.body[0]["active"], false);
        assert_eq!(
            app.count("select count(*) from t_semgrep_rule_set where files like '%python/mixed.yaml%' and files not like '%py.audit%'")
                .await,
            1
        );

        let everything = app
            .post(
                "/api/v1/rule-sets/catalogue",
                &ciso,
                json!({
                    "commit": COMMIT.to_uppercase(),
                    "languages": ["python"],
                    "licence_sha256": sha256(LICENCE),
                    "includeAuditRules": true,
                    "includeLowConfidenceRules": true,
                }),
            )
            .await;
        assert_eq!(
            everything.status,
            StatusCode::CREATED,
            "{}",
            everything.text
        );
        assert_eq!(everything.body["ruleCount"], 3);
        assert_eq!(everything.body["auditRulesLeftOut"], 0);
        let listed = app.get("/api/v1/rule-sets", &ciso).await;
        assert_eq!(
            listed.body[0]["name"],
            "opengrep/opengrep-rules@f1d2b562b414 (python) with audit rules, low-confidence rules"
        );
    }

    #[tokio::test]
    async fn an_acceptance_of_another_text_or_another_commit_is_refused() {
        let upstream = Upstream::serving(catalogue(COMMIT, LICENCE)).await;
        let app = app("catalogue_refusals", &upstream).await;
        let ciso = app.token("ciso", Role::Ciso).await;
        let refused = |reply: &Reply, detail: &str| {
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.text);
            assert!(reply.detail().starts_with(detail), "{}", reply.text);
        };

        let read = sha256(LICENCE);
        // The licence changed upstream after it was read: what was accepted is not what is fetched.
        upstream.serve(200, catalogue(COMMIT, "Another licence."));
        refused(
            &app.post(
                "/api/v1/rule-sets/catalogue",
                &ciso,
                import(&["python"], &read),
            )
            .await,
            "The licence changed between the preview and this request.",
        );
        refused(
            &app.post(
                "/api/v1/rule-sets/catalogue",
                &ciso,
                json!({"commit": COMMIT, "languages": ["python"]}),
            )
            .await,
            "The licence changed between the preview and this request.",
        );
        let moved = "0123456789abcdef0123456789abcdef01234567";
        upstream.serve(200, catalogue(moved, LICENCE));
        refused(
            &app.post(
                "/api/v1/rule-sets/catalogue",
                &ciso,
                import(&["python"], &read),
            )
            .await,
            &format!(
                "The upstream moved between the preview and this request: you read {COMMIT}, it is now {moved}."
            ),
        );
        let asked = upstream.asked();
        refused(
            &app.post(
                "/api/v1/rule-sets/catalogue",
                &ciso,
                json!({"commit": "f1d2b56", "licence_sha256": read}),
            )
            .await,
            "A full 40-character commit SHA is required, not \"f1d2b56\".",
        );
        assert_eq!(
            upstream.asked(),
            asked,
            "a malformed commit costs no download"
        );
        upstream.serve(200, catalogue(COMMIT, LICENCE));
        refused(
            &app.post(
                "/api/v1/rule-sets/catalogue",
                &ciso,
                import(&["cobol"], &read),
            )
            .await,
            "No such language in this tag: cobol.",
        );
        refused(
            &app.post("/api/v1/rule-sets/catalogue", &ciso, import(&[], &read))
                .await,
            "Choose at least one language",
        );
        assert_eq!(
            app.count("select count(*) from t_semgrep_rule_set").await,
            0
        );
        assert!(app.audited("RULE_SET_UPLOADED").await.is_empty());
    }

    #[tokio::test]
    async fn an_upstream_that_cannot_be_reached_or_read_is_said_never_silent() {
        let upstream = Upstream::serving(Vec::new()).await;
        let app = app("catalogue_unreachable", &upstream).await;
        let ciso = app.token("ciso", Role::Ciso).await;
        let failed = |reply: &Reply, detail: &str| {
            assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{}", reply.text);
            assert_eq!(reply.code(), "unavailable", "{}", reply.text);
            assert!(reply.detail().contains(detail), "{}", reply.text);
        };

        upstream.serve(500, Vec::new());
        failed(
            &app.get("/api/v1/rule-sets/catalogue", &ciso).await,
            "Could not reach opengrep/opengrep-rules. (The rule catalogue: HTTP 500.)",
        );
        upstream.serve(200, b"<html>not an archive</html>".to_vec());
        failed(
            &app.get("/api/v1/rule-sets/catalogue", &ciso).await,
            "The catalogue's archive is not readable",
        );
        upstream.serve(
            200,
            archive(COMMIT, &[("python/a.yaml", "rules:\n- id: a\n")]),
        );
        failed(
            &app.get("/api/v1/rule-sets/catalogue", &ciso).await,
            "No LICENSE file at the root of opengrep/opengrep-rules",
        );
        failed(
            &app.post(
                "/api/v1/rule-sets/catalogue",
                &ciso,
                import(&["python"], &sha256(LICENCE)),
            )
            .await,
            "No LICENSE file",
        );
        assert_eq!(
            upstream.asked(),
            4,
            "a failure is not kept: each call asks again"
        );

        // Through the guard: a deployment's policy refuses this machine, and the refusal is what is said.
        let guarded =
            App::reading_catalogue("catalogue_guarded", upstream.source(Policy::PublicOnly)).await;
        let lead = guarded.token("ciso", Role::Ciso).await;
        let refused = guarded.get("/api/v1/rule-sets/catalogue", &lead).await;
        assert_eq!(refused.status, StatusCode::BAD_GATEWAY, "{}", refused.text);
        assert!(
            refused
                .detail()
                .starts_with("Could not reach opengrep/opengrep-rules. (The rule catalogue: "),
            "{}",
            refused.text
        );
        assert_eq!(upstream.asked(), 4, "nothing was sent past the guard");
    }

    #[tokio::test]
    async fn an_upload_leaves_out_the_same_rules_unless_asked_to_keep_them() {
        let app = App::new("rules_upload_filtered").await;
        let ciso = app.token("ciso", Role::Ciso).await;
        let upload = |extra: Value| {
            let mut body = json!({
                "name": "mine",
                "files": [{"name": "mixed.yaml", "content": MIXED}, {"name": "plain.yaml", "content": "- id: legacy\n"}],
            });
            if let (Some(body), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
                body.extend(extra.clone());
            }
            body
        };

        let filtered = app
            .post("/api/v1/rule-sets", &ciso, upload(json!({})))
            .await;
        assert_eq!(filtered.status, StatusCode::CREATED, "{}", filtered.text);
        assert_eq!(
            filtered.body["ruleCount"], 2,
            "py.vuln and legacy: {}",
            filtered.text
        );
        assert_eq!(filtered.body["fileCount"], 2);
        assert_eq!(filtered.body["auditRulesLeftOut"], 1);
        assert_eq!(filtered.body["lowConfidenceRulesLeftOut"], 1);
        let kept = app
            .post(
                "/api/v1/rule-sets",
                &ciso,
                upload(json!({"includeAuditRules": true, "includeLowConfidenceRules": true})),
            )
            .await;
        assert_eq!(kept.status, StatusCode::CREATED, "{}", kept.text);
        assert_eq!(kept.body["ruleCount"], 4);
        assert_eq!(kept.body["auditRulesLeftOut"], 0);
        assert_eq!(kept.body["lowConfidenceRulesLeftOut"], 0);
        assert_ne!(kept.body["contentHash"], filtered.body["contentHash"]);
        let audited = app.audited("RULE_SET_UPLOADED").await;
        assert_eq!(
            audited.iter().map(|(_, d)| d.as_str()).collect::<Vec<_>>(),
            [
                "Rule set \"mine\" uploaded: 2 files, 2 rules. 1 audit rules left out. 1 low-confidence rules left out.",
                "Rule set \"mine\" uploaded: 2 files, 4 rules. 1 audit rules included on request. 1 low-confidence rules included on request.",
            ]
        );

        let emptied = app
            .post(
                "/api/v1/rule-sets",
                &ciso,
                json!({"name": "audit only", "files": [{"name": "a.yaml", "content": "rules:\n- id: a\n  metadata:\n    subcategory: audit\n"}]}),
            )
            .await;
        assert_eq!(emptied.status, StatusCode::BAD_REQUEST, "{}", emptied.text);
        assert!(
            emptied
                .detail()
                .starts_with("These files hold no rule once the audit rules")
        );
        // Refused as uploaded before the filters run: a file they would have dropped is still named.
        let refused = app
            .post(
                "/api/v1/rule-sets",
                &ciso,
                json!({"name": "x", "files": [{"name": "a.txt", "content": "rules:\n- id: a\n  metadata:\n    confidence: LOW\n"}]}),
            )
            .await;
        assert_eq!(
            refused.detail(),
            "\"a.txt\" is not a YAML file. Semgrep rules are .yaml or .yml."
        );
    }
}

mod plugin_routes {
    use super::*;
    use vectispire_domain::plugins::PluginManifest;
    use vectispire_domain::plugins::PluginManifestExt;

    const IMAGE: &str = "registry.acme.internal/sec/acme-lint@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn manifest(id: &str, image: &str) -> Value {
        json!({
            "id": id,
            "name": "ACME house rules",
            "image": image,
            "languages": ["java", "Kotlin "],
            "arguments": ["--sarif", "{output}", "{source}"],
            "exit_codes": [0, 1],
            "timeout_seconds": 600,
            "signature": {
                "identity": "https://github.com/acme/lint/.github/workflows/release.yml@refs/tags/v1",
                "issuer": "https://token.actions.githubusercontent.com"
            }
        })
    }

    fn digest_of(manifest: &Value) -> String {
        serde_json::from_value::<PluginManifest>(manifest.clone())
            .expect("manifest")
            .digest()
            .as_str()
            .to_owned()
    }

    #[tokio::test]
    async fn the_governor_registers_and_every_account_reads_the_registry() {
        let app = App::new("plugins_register").await;
        let governor = app.token("governor", Role::Superuser).await;
        let admin = app.token("admin", Role::Admin).await;
        let user = app.token("user", Role::User).await;
        app.siem_on(&admin).await;

        let body = manifest("acme-lint", IMAGE);
        let refused = app.post("/api/v1/plugins", &admin, body.clone()).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert_eq!(app.count("select count(*) from t_plugin").await, 0);

        let registered = app.post("/api/v1/plugins", &governor, body.clone()).await;
        assert_eq!(
            registered.status,
            StatusCode::CREATED,
            "{}",
            registered.text
        );
        let digest = digest_of(&body);
        assert_eq!(registered.body["manifestDigest"], digest.as_str());
        assert_eq!(registered.body["enabled"], true);
        assert_eq!(registered.body["createdBy"], "governor");
        assert_eq!(registered.body["manifest"]["exit_codes"], json!([0, 1]));
        assert_eq!(
            registered.body["manifest"]["languages"],
            json!(["java", "kotlin"])
        );
        assert_eq!(registered.body["unsignedWaiver"], Value::Null);
        // The stored row hashes to its key: the agent's fetch serves it.
        let stored = fixtures::texts(
            &app.db,
            &format!("select manifest from t_plugin_manifest where digest = '{digest}'"),
        )
        .await
        .expect("manifest");
        assert_eq!(
            PluginManifest::named_by(&stored[0], &digest)
                .ok()
                .flatten()
                .map(|m| m.digest().as_str().to_owned()),
            Some(digest.clone())
        );
        let audited = app.audited("PLUGIN_REGISTERED").await;
        assert_eq!(audited.len(), 1);
        assert!(audited[0].1.starts_with(&format!("Plugin \"acme-lint\" registered: manifest {}, network none, image {IMAGE}, languages java,kotlin, signed keyless by", &digest[..12])), "{}", audited[0].1);
        assert_eq!(app.siem_events("PLUGIN_CHANGED").await, 1);

        let listed = app.get("/api/v1/plugins", &user).await;
        assert_eq!(listed.status, StatusCode::OK, "{}", listed.text);
        assert_eq!(listed.body.as_array().map(Vec::len), Some(1));
        assert_eq!(
            app.get("/api/v1/plugins/acme-lint", &user).await.body["id"],
            "acme-lint"
        );
        assert_eq!(
            app.get("/api/v1/plugins/nope", &user).await.status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            app.get("/api/v1/plugins?offset=10", &user).await.status,
            StatusCode::BAD_REQUEST
        );

        let again = app.post("/api/v1/plugins", &governor, body).await;
        assert_eq!(
            (again.status, again.code()),
            (StatusCode::CONFLICT, "plugin-conflict")
        );
        assert_eq!(
            again.detail(),
            "A plugin with id \"acme-lint\" is already registered; an id is never reused, since it names every issue the plugin ever opened."
        );

        let bad = app
            .post("/api/v1/plugins", &governor, manifest("x", IMAGE))
            .await;
        assert_eq!(
            (bad.status, bad.detail()),
            (
                StatusCode::BAD_REQUEST,
                "A plugin id is 2 to 40 characters."
            )
        );
    }

    #[tokio::test]
    async fn an_update_keeps_the_id_and_records_only_a_change() {
        let app = App::new("plugins_update").await;
        let governor = app.token("governor", Role::Superuser).await;
        let first = manifest("acme-lint", IMAGE);
        app.post("/api/v1/plugins", &governor, first.clone()).await;

        let same = app
            .put("/api/v1/plugins/acme-lint", &governor, first.clone())
            .await;
        assert_eq!(same.status, StatusCode::OK, "{}", same.text);
        assert!(app.audited("PLUGIN_UPDATED").await.is_empty());

        let next = manifest("acme-lint", &IMAGE.replace("aaaa", "bbbb"));
        let updated = app
            .put("/api/v1/plugins/acme-lint", &governor, next.clone())
            .await;
        assert_eq!(updated.status, StatusCode::OK, "{}", updated.text);
        assert_eq!(updated.body["manifestDigest"], digest_of(&next).as_str());
        // The older manifest is kept: a task queued before names it.
        assert_eq!(app.count("select count(*) from t_plugin_manifest").await, 2);
        let audited = app.audited("PLUGIN_UPDATED").await;
        assert!(audited[0].1.starts_with(&format!(
            "Plugin \"acme-lint\" updated from manifest {}: manifest {}",
            &digest_of(&first)[..12],
            &digest_of(&next)[..12]
        )));

        let renamed = app
            .put("/api/v1/plugins/other-id", &governor, next.clone())
            .await;
        assert_eq!(renamed.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            renamed.detail(),
            "The manifest's id \"acme-lint\" is not the plugin's \"other-id\": an id is never changed, since it names every issue the plugin ever opened."
        );
        let absent = app
            .put(
                "/api/v1/plugins/nope-lint",
                &governor,
                manifest("nope-lint", IMAGE),
            )
            .await;
        assert_eq!(absent.status, StatusCode::NOT_FOUND);
        assert_eq!(app.count("select count(*) from t_plugin_manifest").await, 2);
    }

    #[tokio::test]
    async fn enabling_and_the_signature_waiver_are_the_governors_and_audited_once() {
        let app = App::new("plugins_gestures").await;
        let governor = app.token("governor", Role::Superuser).await;
        let ciso = app.token("ciso", Role::Ciso).await;
        app.post("/api/v1/plugins", &governor, manifest("acme-lint", IMAGE))
            .await;

        assert_eq!(
            app.put(
                "/api/v1/plugins/acme-lint/enabled",
                &ciso,
                json!({"enabled": false})
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );
        let missing = app
            .put("/api/v1/plugins/acme-lint/enabled", &governor, json!({}))
            .await;
        assert_eq!(
            (missing.status, missing.detail()),
            (
                StatusCode::BAD_REQUEST,
                "Say whether the plugin is enabled."
            )
        );
        for _ in 0..2 {
            let off = app
                .put(
                    "/api/v1/plugins/acme-lint/enabled",
                    &governor,
                    json!({"enabled": false}),
                )
                .await;
            assert_eq!(off.body["enabled"], false, "{}", off.text);
        }
        assert_eq!(
            app.audited("PLUGIN_ENABLED_CHANGED").await,
            vec![(
                "acme-lint".to_owned(),
                "Plugin \"acme-lint\" disabled: its activations stop from the next scan."
                    .to_owned()
            )]
        );
        assert_eq!(
            app.put(
                "/api/v1/plugins/nope/enabled",
                &governor,
                json!({"enabled": true})
            )
            .await
            .status,
            StatusCode::NOT_FOUND
        );

        let short = app
            .put(
                "/api/v1/plugins/acme-lint/unsigned-waiver",
                &governor,
                json!({"justification": "soon"}),
            )
            .await;
        assert_eq!(short.status, StatusCode::BAD_REQUEST);
        let none = app
            .call(
                Method::PUT,
                "/api/v1/plugins/acme-lint/unsigned-waiver",
                Some(&governor),
                None,
            )
            .await;
        assert_eq!(none.status, StatusCode::BAD_REQUEST, "{}", none.text);
        let reason = "the vendor signs its images next quarter, ticket SEC-12";
        for _ in 0..2 {
            let waived = app
                .put(
                    "/api/v1/plugins/acme-lint/unsigned-waiver",
                    &governor,
                    json!({"justification": reason}),
                )
                .await;
            assert_eq!(waived.status, StatusCode::OK, "{}", waived.text);
            assert_eq!(waived.body["unsignedWaiver"]["justification"], reason);
            assert_eq!(waived.body["unsignedWaiver"]["waivedBy"], "governor");
        }
        let waived = app.audited("PLUGIN_SIGNATURE_WAIVED").await;
        assert_eq!(waived.len(), 1);
        assert!(
            waived[0].1.ends_with(&format!(
                "which declares a signer, still verified), justified as: {reason}"
            )),
            "{}",
            waived[0].1
        );

        let revoked = app
            .delete("/api/v1/plugins/acme-lint/unsigned-waiver", &governor)
            .await;
        assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.text);
        assert_eq!(revoked.body["unsignedWaiver"], Value::Null);
        let again = app
            .delete("/api/v1/plugins/acme-lint/unsigned-waiver", &governor)
            .await;
        assert_eq!(
            (again.status, again.detail()),
            (
                StatusCode::NOT_FOUND,
                "Plugin \"acme-lint\" has no signature waiver."
            )
        );
        assert_eq!(
            app.audited("PLUGIN_SIGNATURE_WAIVER_REVOKED").await.len(),
            1
        );
    }

    #[tokio::test]
    async fn the_projects_a_plugin_reads_are_governance() {
        let app = App::new("plugins_projects").await;
        let governor = app.token("governor", Role::Superuser).await;
        let auditor = app.token("auditor", Role::Auditor).await;
        let user = app.token("user", Role::User).await;
        app.post("/api/v1/plugins", &governor, manifest("acme-lint", IMAGE))
            .await;
        let project = fixtures::project(&app.db, "Payments", now())
            .await
            .expect("project");
        fixtures::execute(
            &app.db,
            &format!(
                "insert into t_plugin_activation (plugin_id, project_id, activated_at, activated_by)
                 values ('acme-lint', {project}, '2026-09-01 10:00:00', 'ciso')"
            ),
        )
        .await
        .expect("activation");

        assert_eq!(
            app.get("/api/v1/plugins/acme-lint/projects", &user)
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            app.get("/api/v1/plugins/nope/projects", &auditor)
                .await
                .status,
            StatusCode::NOT_FOUND
        );
        let read = app
            .get("/api/v1/plugins/acme-lint/projects", &auditor)
            .await;
        assert_eq!(read.status, StatusCode::OK, "{}", read.text);
        assert_eq!(read.body[0]["projectId"], project);
        assert_eq!(read.body[0]["projectName"], "Payments");
        assert_eq!(read.body[0]["activatedBy"], "ciso");
    }
}

mod report_plugin_routes {
    use super::*;
    use vectispire_domain::report_plugins::ReportPluginManifest;
    use vectispire_domain::report_plugins::ReportPluginManifestExt;

    const IMAGE: &str = "registry.acme.internal/reports/xlsx@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn manifest(id: &str, output: &str) -> Value {
        json!({
            "id": id,
            "name": "ACME workbook",
            "image": IMAGE,
            "export_schema": 1,
            "arguments": ["--in", "{input}/export.json"],
            "output": output,
            "media_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "signature": {"identity": "me@example.com", "issuer": "https://issuer.example"}
        })
    }

    fn digest(manifest: &Value) -> String {
        serde_json::from_value::<ReportPluginManifest>(manifest.clone())
            .expect("manifest")
            .digest()
    }

    #[tokio::test]
    async fn a_registration_under_four_eyes_waits_for_somebody_else() {
        let app = App::new("reports_four_eyes").await;
        let governor = app.token("governor", Role::Superuser).await;
        let admin = app.token("admin", Role::Admin).await;
        let ciso = app.token("ciso", Role::Ciso).await;
        let user = app.token("user", Role::User).await;
        app.siem_on(&admin).await;
        let body = manifest("acme-xlsx", "r.xlsx");
        let digest = digest(&body);

        assert_eq!(
            app.post("/api/v1/report-plugins", &admin, body.clone())
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        let registered = app
            .post("/api/v1/report-plugins", &governor, body.clone())
            .await;
        assert_eq!(
            registered.status,
            StatusCode::CREATED,
            "{}",
            registered.text
        );
        assert_eq!(registered.body["approvedDigest"], Value::Null);
        assert_eq!(registered.body["pendingDigest"], digest.as_str());
        assert_eq!(
            registered.body["manifests"][0]["status"],
            "pending_approval"
        );
        assert_eq!(
            registered.body["manifests"][0]["manifest"]["max_output_bytes"],
            20_971_520
        );
        let audited = app.audited("REPORT_PLUGIN_REGISTERED").await;
        assert!(audited[0].1.starts_with(&format!(
            "Report plugin \"acme-xlsx\" registered, manifest {digest} pending a second person's approval (four-eyes): image registry.acme.internal/"
        )), "{}", audited[0].1);
        assert_eq!(app.siem_events("REPORT_PLUGIN_CHANGED").await, 1);

        assert_eq!(
            app.get("/api/v1/report-plugins", &user).await.status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            app.get("/api/v1/report-plugins/acme-xlsx", &ciso)
                .await
                .body["id"],
            "acme-xlsx"
        );
        let taken = app.post("/api/v1/report-plugins", &governor, body).await;
        assert_eq!(
            (taken.status, taken.code()),
            (StatusCode::CONFLICT, "report-plugin-id-taken")
        );

        let path = format!("/api/v1/report-plugins/acme-xlsx/manifests/{digest}/approval");
        let own = app.post(&path, &governor, json!({})).await;
        assert_eq!(
            (own.status, own.code()),
            (StatusCode::CONFLICT, "report-plugin-four-eyes"),
            "{}",
            own.text
        );
        assert_eq!(
            app.post(&path, &user, json!({})).await.status,
            StatusCode::FORBIDDEN
        );
        let approved = app.post(&path, &ciso, json!({})).await;
        assert_eq!(approved.status, StatusCode::OK, "{}", approved.text);
        assert_eq!(approved.body["approvedDigest"], digest.as_str());
        assert_eq!(approved.body["pendingDigest"], Value::Null);
        assert_eq!(approved.body["manifests"][0]["approvalFourEyes"], true);
        assert_eq!(approved.body["manifests"][0]["approvedBy"], "ciso");
        let again = app.post(&path, &admin, json!({})).await;
        assert_eq!(
            (again.status, again.code()),
            (StatusCode::CONFLICT, "report-plugin-not-pending")
        );
        assert_eq!(
            app.post(
                "/api/v1/report-plugins/acme-xlsx/manifests/nope/approval",
                &ciso,
                json!({})
            )
            .await
            .status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(app.audited("REPORT_PLUGIN_APPROVED").await.len(), 1);
    }

    #[tokio::test]
    async fn an_approver_the_registrant_administered_is_not_a_second_pair_of_eyes() {
        let app = App::new("reports_independence").await;
        let governor = app.token("governor", Role::Superuser).await;
        let ciso = app.token("ciso", Role::Ciso).await;
        let governor_id = app
            .count("select id from t_user where username = 'governor'")
            .await;
        let ciso_id = app
            .count("select id from t_user where username = 'ciso'")
            .await;
        fixtures::account_gesture(&app.db, ciso_id, governor_id, "created", now())
            .await
            .expect("gesture");
        let body = manifest("acme-xlsx", "r.xlsx");
        app.post("/api/v1/report-plugins", &governor, body.clone())
            .await;
        let refused = app
            .post(
                &format!(
                    "/api/v1/report-plugins/acme-xlsx/manifests/{}/approval",
                    digest(&body)
                ),
                &ciso,
                json!({}),
            )
            .await;
        assert_eq!(
            (refused.status, refused.code()),
            (StatusCode::CONFLICT, "approver-not-independent"),
            "{}",
            refused.text
        );
        assert_eq!(
            refused.detail(),
            "governor created your account within the last 30 days, so you cannot approve what governor wrote: four-eyes needs an approver governor did not administer. Somebody else has to approve it."
        );
        assert_eq!(refused.body["gesture"], "created");
        assert_eq!(refused.body["windowDays"], 30);
        assert_eq!(
            app.count("select count(*) from t_report_plugin where approved_digest is not null")
                .await,
            0
        );
    }

    #[tokio::test]
    async fn without_four_eyes_a_manifest_serves_at_once_and_an_update_follows_the_rule() {
        let app = App::new("reports_update").await;
        let governor = app.token("governor", Role::Superuser).await;
        settings::put(&app.db, "triage_four_eyes_required", "false")
            .await
            .expect("setting");
        let first = manifest("acme-xlsx", "r.xlsx");
        let registered = app
            .post("/api/v1/report-plugins", &governor, first.clone())
            .await;
        assert_eq!(
            registered.body["approvedDigest"],
            digest(&first).as_str(),
            "{}",
            registered.text
        );
        assert_eq!(registered.body["manifests"][0]["approvalFourEyes"], false);

        let same = app
            .put("/api/v1/report-plugins/acme-xlsx", &governor, first.clone())
            .await;
        assert_eq!(same.status, StatusCode::OK, "{}", same.text);
        assert!(app.audited("REPORT_PLUGIN_UPDATED").await.is_empty());

        settings::put(&app.db, "triage_four_eyes_required", "true")
            .await
            .expect("setting");
        let second = manifest("acme-xlsx", "second.xlsx");
        let pending = app
            .put(
                "/api/v1/report-plugins/acme-xlsx",
                &governor,
                second.clone(),
            )
            .await;
        assert_eq!(
            pending.body["pendingDigest"],
            digest(&second).as_str(),
            "{}",
            pending.text
        );
        assert_eq!(pending.body["approvedDigest"], digest(&first).as_str());
        let third = manifest("acme-xlsx", "third.xlsx");
        let set_aside = app
            .put("/api/v1/report-plugins/acme-xlsx", &governor, third.clone())
            .await;
        assert_eq!(set_aside.status, StatusCode::OK, "{}", set_aside.text);
        let statuses = fixtures::pairs(
            &app.db,
            "select digest, status from t_report_plugin_manifest order by registered_at, digest",
        )
        .await
        .expect("statuses");
        assert!(
            statuses.contains(&(digest(&second), "superseded".to_owned())),
            "{statuses:?}"
        );
        let audited = app.audited("REPORT_PLUGIN_UPDATED").await;
        // The column keeps 255 characters: the outcome and the manifest serving meanwhile survive the cut.
        assert!(
            audited[1].1.contains(&format!(
                "pending a second person's approval (four-eyes); manifest {} serves meanwhile",
                digest(&first)
            )),
            "{}",
            audited[1].1
        );

        let renamed = app
            .put("/api/v1/report-plugins/other-id", &governor, third)
            .await;
        assert_eq!(renamed.status, StatusCode::BAD_REQUEST);
        let absent = app
            .put(
                "/api/v1/report-plugins/nope-xlsx",
                &governor,
                manifest("nope-xlsx", "r.xlsx"),
            )
            .await;
        assert_eq!(absent.status, StatusCode::NOT_FOUND);
        let wrong = app
            .post(
                "/api/v1/report-plugins",
                &governor,
                manifest("bad-out", "r.xlsm"),
            )
            .await;
        assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_withdrawn_digest_never_comes_back_and_enabling_is_audited_once() {
        let app = App::new("reports_withdraw").await;
        let governor = app.token("governor", Role::Superuser).await;
        let ciso = app.token("ciso", Role::Ciso).await;
        settings::put(&app.db, "triage_four_eyes_required", "false")
            .await
            .expect("setting");
        let body = manifest("acme-xlsx", "r.xlsx");
        let digest = digest(&body);
        app.post("/api/v1/report-plugins", &governor, body.clone())
            .await;
        let path = format!("/api/v1/report-plugins/acme-xlsx/manifests/{digest}/withdrawal");

        assert_eq!(
            app.post(&path, &ciso, json!({"justification": "x".repeat(30)}))
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        let short = app
            .post(&path, &governor, json!({"justification": "bad"}))
            .await;
        assert_eq!(short.status, StatusCode::BAD_REQUEST);
        let reason = "the renderer copied the export into its own logs";
        let withdrawn = app
            .post(&path, &governor, json!({"justification": reason}))
            .await;
        assert_eq!(withdrawn.status, StatusCode::OK, "{}", withdrawn.text);
        assert_eq!(withdrawn.body["approvedDigest"], Value::Null);
        assert_eq!(withdrawn.body["manifests"][0]["status"], "withdrawn");
        assert_eq!(
            withdrawn.body["manifests"][0]["withdrawalJustification"],
            reason
        );
        assert_eq!(
            app.audited("REPORT_PLUGIN_WITHDRAWN").await,
            vec![(
                "acme-xlsx".to_owned(),
                format!(
                    "Report plugin \"acme-xlsx\" manifest {digest} withdrawn (was approved, 0 document(s) withdrawn with it): {reason}"
                )
            )]
        );
        let again = app
            .post(&path, &governor, json!({"justification": reason}))
            .await;
        assert_eq!(
            (again.status, again.code()),
            (StatusCode::CONFLICT, "report-plugin-withdrawn")
        );
        let back = app
            .put("/api/v1/report-plugins/acme-xlsx", &governor, body)
            .await;
        assert_eq!(
            (back.status, back.code()),
            (StatusCode::CONFLICT, "report-plugin-withdrawn")
        );

        let missing = app
            .put(
                "/api/v1/report-plugins/acme-xlsx/enabled",
                &governor,
                json!({}),
            )
            .await;
        assert_eq!(
            (missing.status, missing.detail()),
            (
                StatusCode::BAD_REQUEST,
                "Say whether the report plugin is enabled."
            )
        );
        for _ in 0..2 {
            let off = app
                .put(
                    "/api/v1/report-plugins/acme-xlsx/enabled",
                    &governor,
                    json!({"enabled": false}),
                )
                .await;
            assert_eq!(off.body["enabled"], false, "{}", off.text);
        }
        assert_eq!(app.audited("REPORT_PLUGIN_ENABLED_CHANGED").await.len(), 1);
        assert_eq!(
            app.put(
                "/api/v1/report-plugins/nope/enabled",
                &governor,
                json!({"enabled": true})
            )
            .await
            .status,
            StatusCode::NOT_FOUND
        );
    }
}

mod licence_routes {
    use super::*;

    const SBOM: &str = r#"{"artifacts":[{"name":"gpl-lib","version":"1.0","purl":"pkg:maven/a/gpl-lib@1.0","licenses":[{"value":"GPL-3.0-only"}]},{"name":"mit-lib","version":"2.0","licenses":["MIT"]}]}"#;

    /// Two repositories, each with a completed scan carrying an SBOM; a user granted the first alone.
    async fn estate(app: &App) -> (i64, i64) {
        let mine = fixtures::repository(&app.db, "https://git.example/mine.git", "mine")
            .await
            .expect("repo");
        let theirs = fixtures::repository(&app.db, "https://git.example/theirs.git", "theirs")
            .await
            .expect("repo");
        for repository in [mine, theirs] {
            fixtures::scan(&app.db, repository, "completed", now())
                .await
                .expect("scan");
        }
        fixtures::execute(&app.db, &format!("update t_scan set sbom = '{SBOM}'"))
            .await
            .expect("sbom");
        settings::put(&app.db, "target_visibility", "assigned")
            .await
            .expect("setting");
        (mine, theirs)
    }

    #[tokio::test]
    async fn a_reader_sees_the_licences_of_their_own_targets_only() {
        let app = App::new("licences_read").await;
        let (mine, theirs) = estate(&app).await;
        let user = app.token("user", Role::User).await;
        let user_id = app
            .count("select id from t_user where username = 'user'")
            .await;
        fixtures::grant(&app.db, Some(user_id), None, "repository", mine)
            .await
            .expect("grant");
        let auditor = app.token("auditor", Role::Auditor).await;

        let own = app.get("/api/v1/licenses/inventory", &user).await;
        assert_eq!(own.status, StatusCode::OK, "{}", own.text);
        let entries = own.body.as_array().expect("entries");
        assert_eq!(entries.len(), 2);
        assert!(
            entries
                .iter()
                .all(|e| e["targetId"] == mine && e["targetName"] == "mine")
        );
        assert_eq!(entries[0]["packageName"], "gpl-lib");
        assert_eq!(entries[0]["purl"], "pkg:maven/a/gpl-lib@1.0");
        assert_eq!(entries[0]["riskCategory"], "STRONG_COPYLEFT");
        assert_eq!(entries[0]["compliant"], false);
        assert_eq!(
            entries[0]["violationReason"],
            "License GPL-3.0-only is forbidden under active compliance policy (STRONG_COPYLEFT)"
        );

        // Somebody else's target: an absence, never a refusal.
        let hidden = app
            .get(
                &format!("/api/v1/licenses/inventory?repositoryId={theirs}"),
                &user,
            )
            .await;
        assert_eq!(
            (hidden.status, hidden.detail()),
            (StatusCode::NOT_FOUND, "Target not found.")
        );
        // The estate's counts are no restricted reader's.
        assert_eq!(
            app.get("/api/v1/licenses/summary", &user).await.status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            app.get("/api/v1/licenses/conflicts", &user).await.status,
            StatusCode::NOT_FOUND
        );
        let named = app
            .get(
                &format!("/api/v1/licenses/summary?repositoryId={mine}"),
                &user,
            )
            .await;
        assert_eq!(named.status, StatusCode::OK, "{}", named.text);
        assert_eq!(named.body["totalDependencies"], 2);
        assert_eq!(named.body["nonCompliantCount"], 1);

        let estate = app.get("/api/v1/licenses/summary", &auditor).await;
        assert_eq!(estate.body["totalDependencies"], 4, "{}", estate.text);
        let page = app
            .get("/api/v1/licenses/inventory?limit=1&offset=1", &auditor)
            .await;
        assert_eq!(page.body.as_array().map(Vec::len), Some(1));
        assert_eq!(page.body[0]["packageName"], "mit-lib");
        assert_eq!(
            app.get("/api/v1/licenses/inventory?limit=2&offset=1", &auditor)
                .await
                .status,
            StatusCode::BAD_REQUEST
        );

        let conflicts = app
            .get(
                &format!("/api/v1/licenses/conflicts?repositoryId={mine}"),
                &user,
            )
            .await;
        assert_eq!(
            conflicts.body[0]["verdict"], "STRONG_COPYLEFT_PROPRIETARY",
            "{}",
            conflicts.text
        );
        let reciprocal = app
            .get(
                &format!("/api/v1/licenses/conflicts?repositoryId={mine}&proprietary=false"),
                &user,
            )
            .await;
        assert_eq!(reciprocal.body[0]["compatibility"], "CONDITIONAL");
        assert_eq!(
            app.get("/api/v1/licenses/matrix", &user)
                .await
                .body
                .as_array()
                .map(Vec::len),
            Some(9)
        );
    }

    #[tokio::test]
    async fn an_images_scan_that_is_a_hidden_repositorys_shows_nothing_of_that_repository() {
        let app = App::new("licences_image").await;
        let repository = fixtures::repository(&app.db, "https://git.example/hidden.git", "hidden")
            .await
            .expect("repo");
        let image = fixtures::container(&app.db, "nginx", "1.27")
            .await
            .expect("image");
        fixtures::scan(&app.db, repository, "completed", now())
            .await
            .expect("scan");
        fixtures::execute(
            &app.db,
            &format!("update t_scan set container_id = {image}"),
        )
        .await
        .expect("image");
        let scan = app.count("select max(id) from t_scan").await;
        fixtures::execute(
            &app.db,
            &format!(
                "insert into t_finding (scan_id, type, identifier, package_name, package_version, source, is_kev, created_at)
                 values ({scan}, 'license', 'GPL-3.0-only', 'gpl-lib', '1.0', 'trivy-license', false, '2026-09-26 10:00:00')"
            ),
        )
        .await
        .expect("finding");
        settings::put(&app.db, "target_visibility", "assigned")
            .await
            .expect("setting");
        let user = app.token("user", Role::User).await;
        let user_id = app
            .count("select id from t_user where username = 'user'")
            .await;
        fixtures::grant(&app.db, Some(user_id), None, "container", image)
            .await
            .expect("grant");
        let auditor = app.token("auditor", Role::Auditor).await;

        // The scan is the repository's: its entries are keyed to it, which the image's reader does not see.
        let read = app
            .get(
                &format!("/api/v1/licenses/inventory?containerId={image}"),
                &user,
            )
            .await;
        assert_eq!(read.status, StatusCode::OK, "{}", read.text);
        assert_eq!(read.body, json!([]));
        let whole = app
            .get(
                &format!("/api/v1/licenses/inventory?containerId={image}"),
                &auditor,
            )
            .await;
        assert_eq!(whole.body[0]["targetName"], "hidden", "{}", whole.text);
    }

    #[tokio::test]
    async fn the_policy_is_the_security_leads_and_judges_at_once() {
        let app = App::new("licences_policy").await;
        let (mine, _) = estate(&app).await;
        let ciso = app.token("ciso", Role::Ciso).await;
        let user = app.token("user", Role::User).await;

        let default = app.get("/api/v1/licenses/policy", &user).await;
        assert_eq!(
            default.body,
            json!({"disallowedCategories": ["STRONG_COPYLEFT", "FORBIDDEN"], "explicitlyAllowedLicenses": [], "explicitlyDisallowedLicenses": []})
        );
        let body = json!({"disallowedCategories": ["FORBIDDEN"], "explicitlyDisallowedLicenses": [" mit ", null]});
        assert_eq!(
            app.put("/api/v1/licenses/policy", &user, body.clone())
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        let saved = app.put("/api/v1/licenses/policy", &ciso, body).await;
        assert_eq!(saved.status, StatusCode::OK, "{}", saved.text);
        assert_eq!(saved.body["explicitlyDisallowedLicenses"], json!(["MIT"]));
        let row = fixtures::pairs(
            &app.db,
            "select disallowed_categories, disallowed_licenses from t_license_policy where id = 1",
        )
        .await
        .expect("row");
        assert_eq!(row, vec![("FORBIDDEN".to_owned(), "MIT".to_owned())]);
        assert_eq!(
            app.audited("SETTING_UPDATED").await,
            vec![(
                "license_policy".to_owned(),
                "Updated open source license compliance policy (disallowed=[FORBIDDEN])".to_owned()
            )]
        );
        // Judged by the new policy at the next read: GPL allowed now, MIT refused by name.
        let summary = app
            .get(
                &format!("/api/v1/licenses/summary?repositoryId={mine}"),
                &ciso,
            )
            .await;
        assert_eq!(summary.body["nonCompliantCount"], 1, "{}", summary.text);
        let inventory = app
            .get(
                &format!("/api/v1/licenses/inventory?repositoryId={mine}"),
                &ciso,
            )
            .await;
        assert_eq!(inventory.body[1]["packageName"], "mit-lib");
        assert_eq!(inventory.body[1]["compliant"], false);

        let comma = app
            .put(
                "/api/v1/licenses/policy",
                &ciso,
                json!({"explicitlyAllowedLicenses": ["MIT,BSD"]}),
            )
            .await;
        assert_eq!(comma.status, StatusCode::BAD_REQUEST);
        let unknown = app
            .put(
                "/api/v1/licenses/policy",
                &ciso,
                json!({"disallowedCategories": ["NOPE"]}),
            )
            .await;
        assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    }
}

mod project_activation_routes {
    use super::*;

    const IMAGE: &str = "registry.acme.internal/sec/acme-lint@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const REPORT_IMAGE: &str = "registry.acme.internal/reports/xlsx@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    #[tokio::test]
    async fn a_security_lead_switches_a_scanner_plugin_on_for_a_project_once() {
        let app = App::new("activations_scanner").await;
        let governor = app.token("governor", Role::Superuser).await;
        let ciso = app.token("ciso", Role::Ciso).await;
        let user = app.token("user", Role::User).await;
        app.post(
            "/api/v1/plugins",
            &governor,
            json!({"id": "acme-lint", "name": "ACME", "image": IMAGE, "languages": ["java"]}),
        )
        .await;
        let project = fixtures::project(&app.db, "Payments", now())
            .await
            .expect("project");
        let path = format!("/api/v1/projects/{project}/plugins/acme-lint");

        assert_eq!(
            app.put(&path, &user, json!({})).await.status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            app.put("/api/v1/projects/999/plugins/acme-lint", &ciso, json!({}))
                .await
                .status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            app.put(
                &format!("/api/v1/projects/{project}/plugins/nope"),
                &ciso,
                json!({})
            )
            .await
            .status,
            StatusCode::NOT_FOUND
        );
        for _ in 0..2 {
            let on = app.put(&path, &ciso, json!({})).await;
            assert_eq!(on.status, StatusCode::OK, "{}", on.text);
            assert_eq!(on.body["projectName"], "Payments");
        }
        assert_eq!(app.audited("PLUGIN_ACTIVATED").await.len(), 1);
        let listed = app
            .get(&format!("/api/v1/projects/{project}/plugins"), &ciso)
            .await;
        assert_eq!(listed.body[0]["pluginId"], "acme-lint", "{}", listed.text);
        assert_eq!(
            app.get(&format!("/api/v1/projects/{project}/plugins"), &user)
                .await
                .status,
            StatusCode::FORBIDDEN
        );

        assert_eq!(
            app.delete(&path, &ciso).await.status,
            StatusCode::NO_CONTENT
        );
        let again = app.delete(&path, &ciso).await;
        assert_eq!(
            (again.status, again.detail().to_owned()),
            (
                StatusCode::NOT_FOUND,
                format!("Plugin \"acme-lint\" is not switched on for project {project}.")
            )
        );
        assert_eq!(app.audited("PLUGIN_DEACTIVATED").await.len(), 1);
    }

    #[tokio::test]
    async fn a_report_plugin_is_switched_on_once_approved_for_a_project_seen_whole() {
        let app = App::new("activations_reports").await;
        let governor = app.token("governor", Role::Superuser).await;
        let ciso = app.token("ciso", Role::Ciso).await;
        let user = app.token("user", Role::User).await;
        let body = json!({
            "id": "acme-xlsx", "name": "ACME workbook", "image": REPORT_IMAGE, "export_schema": 1, "output": "r.xlsx",
            "media_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "signature": {"identity": "me@example.com", "issuer": "https://issuer.example"}
        });
        app.post("/api/v1/report-plugins", &governor, body).await;
        let project = fixtures::project(&app.db, "Payments", now())
            .await
            .expect("project");
        let repository = fixtures::repository(&app.db, "https://git.example/p.git", "p")
            .await
            .expect("repo");
        fixtures::execute(
            &app.db,
            &format!("update t_repository set project_id = {project} where id = {repository}"),
        )
        .await
        .expect("file");
        let path = format!("/api/v1/projects/{project}/report-plugins/acme-xlsx");

        // Pending under four-eyes: nothing to switch on yet.
        let pending = app.put(&path, &ciso, json!({})).await;
        assert_eq!(
            (pending.status, pending.code()),
            (StatusCode::CONFLICT, "report-plugin-not-approved"),
            "{}",
            pending.text
        );
        let digest = app
            .get("/api/v1/report-plugins/acme-xlsx", &ciso)
            .await
            .body["pendingDigest"]
            .as_str()
            .expect("digest")
            .to_owned();
        app.post(
            &format!("/api/v1/report-plugins/acme-xlsx/manifests/{digest}/approval"),
            &ciso,
            json!({}),
        )
        .await;
        let on = app.put(&path, &ciso, json!({})).await;
        assert_eq!(on.status, StatusCode::OK, "{}", on.text);
        assert_eq!(on.body["pluginName"], "ACME workbook");
        assert_eq!(app.audited("REPORT_PLUGIN_ACTIVATED").await.len(), 1);

        // A reader who does not see the project's repository sees no project.
        settings::put(&app.db, "target_visibility", "assigned")
            .await
            .expect("setting");
        let hidden = app
            .get(&format!("/api/v1/projects/{project}/report-plugins"), &user)
            .await;
        assert_eq!(
            (hidden.status, hidden.detail()),
            (StatusCode::NOT_FOUND, "Project not found.")
        );
        let user_id = app
            .count("select id from t_user where username = 'user'")
            .await;
        fixtures::grant(&app.db, Some(user_id), None, "repository", repository)
            .await
            .expect("grant");
        let seen = app
            .get(&format!("/api/v1/projects/{project}/report-plugins"), &user)
            .await;
        assert_eq!(seen.body[0]["pluginId"], "acme-xlsx", "{}", seen.text);

        assert_eq!(
            app.delete(&path, &ciso).await.status,
            StatusCode::NO_CONTENT
        );
        assert_eq!(app.delete(&path, &ciso).await.status, StatusCode::NOT_FOUND);
    }
}
