//! The governance and administration calls the screens lacked: the gate's policies written and removed, the
//! audit log filtered, the SIEM export read, saved and tested, the tracker CA's state, the licence conflicts
//! for either release, and the project export's schema.

use super::{Api, ApiResult, Checked};
use crate::session::Bearer;
use vectispire_contracts::api::{AuditEntryView, GatePolicyView, Page, PolicyRequest};
use vectispire_contracts::license_inventory::LicenseConflict;
use vectispire_contracts::settings::TicketCaState;
use vectispire_contracts::siem::{SiemConfigRequest, SiemConfigView, SiemTestRequest, TestResult};

/// What a gate policy is stored for: the global one, or a target's override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyTarget {
    Global,
    Repository(i64),
    Container(i64),
}

impl PolicyTarget {
    /// The route that stores it — and, for an override, removes it. Each written whole, so the test of the
    /// paths the interface names reads them.
    #[must_use]
    pub fn path(self) -> String {
        match self {
            Self::Global => "/api/v1/gate/policies/global".to_owned(),
            Self::Repository(id) => format!("/api/v1/gate/policies/repository/{id}"),
            Self::Container(id) => format!("/api/v1/gate/policies/container/{id}"),
        }
    }

    /// The form's single value for a target (`repository:12`): a select carries one value, a scope is two.
    #[must_use]
    pub fn value(self) -> String {
        match self {
            Self::Global => "global".to_owned(),
            Self::Repository(id) => format!("repository:{id}"),
            Self::Container(id) => format!("container:{id}"),
        }
    }

    /// [`Self::value`] read back; `None` for anything this form did not write, the global scope included —
    /// an override is never stored for it.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let (kind, id) = value.split_once(':')?;
        let id: i64 = id.parse().ok().filter(|id| *id > 0)?;
        match kind {
            "repository" => Some(Self::Repository(id)),
            "container" => Some(Self::Container(id)),
            _ => None,
        }
    }
}

/// The audit log's filters as the screen holds them: a blank one is no filter, and is not sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditFilter {
    /// One of `GET /audit-log/operation-types`.
    pub operation_type: Option<String>,
    /// The account's name, matched exactly by the server.
    pub user: String,
    /// Matched in the descriptions and the resources, case folded.
    pub search: String,
    /// The trail's own order, the oldest first, rather than the newest — the timestamp header's.
    pub oldest_first: bool,
}

impl AuditFilter {
    /// The server's bound on a search term (`BoundedText.SEARCH_MAX`), in UTF-16 units as it counts them.
    pub const SEARCH_MAX: usize = 200;

    /// Whether any filter narrows the log.
    #[must_use]
    pub fn narrows(&self) -> bool {
        self.operation_type.is_some()
            || !self.user.trim().is_empty()
            || !self.search.trim().is_empty()
    }

    /// The query string's pairs, bound by the client rather than spliced into a URL. Snake case: the
    /// route's own spelling, which reads an unknown name as no filter at all.
    #[must_use]
    pub fn pairs(&self, limit: u32, offset: u32) -> Vec<(&'static str, String)> {
        let mut pairs = vec![("limit", limit.to_string()), ("offset", offset.to_string())];
        if let Some(operation) = self
            .operation_type
            .as_ref()
            .filter(|o| !o.trim().is_empty())
        {
            pairs.push(("operation_type", operation.clone()));
        }
        for (name, value) in [("user_id", &self.user), ("search", &self.search)] {
            if !value.trim().is_empty() {
                pairs.push((name, value.trim().to_owned()));
            }
        }
        if self.oldest_first {
            pairs.push(("sort", "timestamp".to_owned()));
        }
        pairs
    }
}

/// The trackers whose inbound webhooks close a ticket's issue the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketProvider {
    Jira,
    Gitlab,
    Github,
    Servicenow,
}

impl TicketProvider {
    pub const ALL: [Self; 4] = [Self::Jira, Self::Gitlab, Self::Github, Self::Servicenow];

    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Jira => "jira",
            Self::Gitlab => "gitlab",
            Self::Github => "github",
            Self::Servicenow => "servicenow",
        }
    }

    /// The address a tracker posts to, on this page's own origin: the one the tracker reaches this
    /// installation by is the one its browser did.
    #[must_use]
    pub fn webhook_url(self, origin: &str) -> String {
        format!(
            "{}/api/v1/tickets/webhook/{}",
            origin.trim_end_matches('/'),
            self.wire_name()
        )
    }
}

impl Api {
    pub async fn save_gate_policy(
        &self,
        token: &Bearer,
        target: PolicyTarget,
        request: &PolicyRequest,
    ) -> ApiResult<GatePolicyView> {
        self.put(&target.path(), request, token).await
    }

    /// The override removed: the target inherits again. The global policy has no such route.
    pub async fn remove_gate_policy(&self, token: &Bearer, target: PolicyTarget) -> ApiResult<()> {
        self.delete(&target.path(), token).await
    }

    pub async fn audit_page(
        &self,
        token: &Bearer,
        filter: &AuditFilter,
        limit: u32,
        offset: u32,
    ) -> ApiResult<Page<AuditEntryView>> {
        self.send(
            self.http
                .get(self.url("/api/v1/audit-log"))
                .query(&filter.pairs(limit, offset)),
            Some(token),
        )
        .await
    }

    /// The operations the log holds — the operation filter's choices.
    pub async fn audit_operation_types(&self, token: &Bearer) -> ApiResult<Vec<String>> {
        self.get("/api/v1/audit-log/operation-types", token).await
    }

    pub async fn siem_config(&self, token: &Bearer) -> ApiResult<SiemConfigView> {
        self.get("/api/v1/siem/config", token).await
    }

    pub async fn save_siem_config(
        &self,
        token: &Bearer,
        request: &SiemConfigRequest,
    ) -> ApiResult<SiemConfigView> {
        self.put("/api/v1/siem/config", request, token).await
    }

    pub async fn test_siem(
        &self,
        token: &Bearer,
        request: &SiemTestRequest,
    ) -> ApiResult<TestResult> {
        self.post("/api/v1/siem/test", request, Some(token)).await
    }

    pub async fn ticket_ca(&self, token: &Bearer) -> ApiResult<TicketCaState> {
        self.get("/api/v1/settings/ticket-ca", token).await
    }

    /// The conflicts for a proprietary release, or for one under an open licence.
    pub async fn license_conflicts_for(
        &self,
        token: &Bearer,
        proprietary: bool,
    ) -> ApiResult<Vec<LicenseConflict>> {
        self.send(
            self.http
                .get(self.url("/api/v1/licenses/conflicts"))
                .query(&[("proprietary", proprietary.to_string())]),
            Some(token),
        )
        .await
    }

    /// The JSON Schema of the project export's `major`, as the server serves it.
    pub async fn export_schema(&self, token: &Bearer, major: i32) -> Checked<Vec<u8>> {
        self.bytes(&format!("/api/v1/schemas/project-export/{major}"), token)
            .await
    }
}

#[cfg(test)]
mod tests {
    //! The requests as they leave the client — method, path, query and body — read by a server that keeps what
    //! it was sent: the screens' tests see the forms, only a request on the wire shows what the forms send.

    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use vectispire_kernel::secret::Secret;

    /// A server answering one request with `status` and `body`; the request comes back through the channel.
    fn recording(status: u16, body: &'static str) -> (Api, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (sent, received) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut chunk = [0_u8; 4096];
            // Headers, then as many bytes as `content-length` announces.
            loop {
                let n = stream.read(&mut chunk).unwrap();
                request.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&request).to_string();
                if let Some(end) = text.find("\r\n\r\n") {
                    let length = text
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if request.len() >= end + 4 + length || n == 0 {
                        break;
                    }
                }
            }
            sent.send(String::from_utf8_lossy(&request).to_string())
                .unwrap();
            let _ = write!(
                stream,
                "HTTP/1.1 {status} Answer\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        });
        let api = Api {
            base,
            http: reqwest::Client::new(),
            end: None,
        };
        (api, received)
    }

    fn run<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn token() -> Bearer {
        Bearer::Session(Secret::new("t"))
    }

    fn body(request: &str) -> serde_json::Value {
        serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    }

    const POLICY: &str = r#"{"kind":"global","targetId":null,"targetName":null,"version":4,"failOnSeverity":null,"failOnKev":true,"fixableOnly":false,"includeTriaged":false,"includeAiReview":false,"failOnUncoveredLanguages":false,"includePlugins":true,"note":"why","createdBy":"ciso","createdAt":null}"#;

    #[test]
    fn a_policy_is_put_on_its_scope_with_every_flag_and_none_as_the_word() {
        let (api, request) = recording(200, POLICY);
        let sent = PolicyRequest {
            fail_on_severity: Some("none".to_owned()),
            fail_on_kev: Some(true),
            fixable_only: Some(false),
            include_triaged: Some(false),
            include_ai_review: Some(false),
            fail_on_uncovered_languages: Some(false),
            include_plugins: Some(true),
            note: Some("why".to_owned()),
        };
        let stored = run(api.save_gate_policy(&token(), PolicyTarget::Global, &sent)).unwrap();
        assert_eq!(stored.version, 4);
        let request = request.recv().unwrap();
        assert!(
            request.starts_with("PUT /api/v1/gate/policies/global HTTP/1.1"),
            "{request}"
        );
        let json = body(&request);
        assert_eq!(json["failOnSeverity"], "none");
        for flag in [
            "failOnKev",
            "fixableOnly",
            "includeTriaged",
            "includeAiReview",
            "failOnUncoveredLanguages",
            "includePlugins",
        ] {
            assert!(json[flag].is_boolean(), "{flag} not sent: {json}");
        }
    }

    #[test]
    fn an_override_is_removed_by_its_kind_and_id() {
        let (api, request) = recording(204, "");
        run(api.remove_gate_policy(&token(), PolicyTarget::Container(7))).unwrap();
        let request = request.recv().unwrap();
        assert!(
            request.starts_with("DELETE /api/v1/gate/policies/container/7 HTTP/1.1"),
            "{request}"
        );
    }

    #[test]
    fn the_audit_filters_travel_as_the_route_spells_them_and_blanks_do_not() {
        let (api, request) = recording(200, r#"{"items":[],"total":0,"limit":50,"offset":100}"#);
        let filter = AuditFilter {
            operation_type: Some("GATE_POLICY_UPDATED".to_owned()),
            user: "  ciso ".to_owned(),
            search: "global policy".to_owned(),
            oldest_first: true,
        };
        run(api.audit_page(&token(), &filter, 50, 100)).unwrap();
        let line = request.recv().unwrap().lines().next().unwrap().to_owned();
        assert_eq!(
            line,
            "GET /api/v1/audit-log?limit=50&offset=100&operation_type=GATE_POLICY_UPDATED&user_id=ciso&search=global+policy&sort=timestamp HTTP/1.1"
        );

        let (api, request) = recording(200, r#"{"items":[],"total":0,"limit":50,"offset":0}"#);
        let blank = AuditFilter {
            operation_type: None,
            user: "   ".to_owned(),
            search: String::new(),
            oldest_first: false,
        };
        run(api.audit_page(&token(), &blank, 50, 0)).unwrap();
        let line = request.recv().unwrap().lines().next().unwrap().to_owned();
        assert_eq!(line, "GET /api/v1/audit-log?limit=50&offset=0 HTTP/1.1");
    }

    #[test]
    fn the_conflicts_are_asked_for_the_release_chosen() {
        for (proprietary, query) in [(true, "proprietary=true"), (false, "proprietary=false")] {
            let (api, request) = recording(200, "[]");
            run(api.license_conflicts_for(&token(), proprietary)).unwrap();
            let line = request.recv().unwrap().lines().next().unwrap().to_owned();
            assert_eq!(
                line,
                format!("GET /api/v1/licenses/conflicts?{query} HTTP/1.1")
            );
        }
    }

    #[test]
    fn the_siem_is_saved_and_tested_on_its_routes() {
        let view = r#"{"enabled":true,"protocol":"WEBHOOK","endpoint":"https://c.example/x","hasAuthHeader":true,"minSeverity":"HIGH","tlsCaPem":null,"tlsCaSubject":null,"tlsCaNotAfter":null,"updatedAt":null}"#;
        let (api, request) = recording(200, view);
        let saved = SiemConfigRequest {
            enabled: true,
            protocol: Some("WEBHOOK".to_owned()),
            endpoint: Some("https://c.example/x".to_owned()),
            auth_header: Some(Secret::new("Bearer s3cret")),
            min_severity: Some("HIGH".to_owned()),
            tls_ca_pem: None,
        };
        assert!(
            run(api.save_siem_config(&token(), &saved))
                .unwrap()
                .has_auth_header
        );
        let request = request.recv().unwrap();
        assert!(
            request.starts_with("PUT /api/v1/siem/config HTTP/1.1"),
            "{request}"
        );
        assert_eq!(body(&request)["authHeader"], "Bearer s3cret");

        let (api, request) = recording(
            200,
            r#"{"success":false,"message":"refused","statusCode":0}"#,
        );
        let outcome = run(api.test_siem(
            &token(),
            &SiemTestRequest {
                endpoint: Some("c:514".to_owned()),
                ..Default::default()
            },
        ))
        .unwrap();
        assert!(!outcome.success);
        assert!(
            request
                .recv()
                .unwrap()
                .starts_with("POST /api/v1/siem/test HTTP/1.1")
        );
    }

    #[test]
    fn the_schema_and_the_tracker_ca_are_read_where_the_server_serves_them() {
        let (api, request) = recording(200, r#"{"$schema":"x"}"#);
        let bytes = run(api.export_schema(&token(), 1)).unwrap();
        assert_eq!(bytes, br#"{"$schema":"x"}"#);
        assert!(
            request
                .recv()
                .unwrap()
                .starts_with("GET /api/v1/schemas/project-export/1 HTTP/1.1")
        );

        let (api, request) = recording(200, r#"{"pinned":true,"subject":null,"notAfter":null}"#);
        assert!(run(api.ticket_ca(&token())).unwrap().pinned);
        assert!(
            request
                .recv()
                .unwrap()
                .starts_with("GET /api/v1/settings/ticket-ca HTTP/1.1")
        );
    }

    #[test]
    fn a_policy_target_reads_back_only_what_the_form_wrote() {
        for target in [PolicyTarget::Repository(12), PolicyTarget::Container(3)] {
            assert_eq!(PolicyTarget::parse(&target.value()), Some(target));
        }
        for unread in [
            "",
            "global",
            "repository:",
            "repository:0",
            "repository:-2",
            "team:4",
            "container:x",
        ] {
            assert_eq!(PolicyTarget::parse(unread), None, "{unread}");
        }
    }

    #[test]
    fn a_webhook_address_is_built_on_the_origin_for_each_tracker() {
        let urls: Vec<String> = TicketProvider::ALL
            .iter()
            .map(|p| p.webhook_url("https://vectispire.example/"))
            .collect();
        assert_eq!(
            urls,
            [
                "https://vectispire.example/api/v1/tickets/webhook/jira",
                "https://vectispire.example/api/v1/tickets/webhook/gitlab",
                "https://vectispire.example/api/v1/tickets/webhook/github",
                "https://vectispire.example/api/v1/tickets/webhook/servicenow",
            ]
        );
    }
}
