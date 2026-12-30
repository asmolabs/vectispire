workspace "Vectispire 2.0.0 Architecture" "C4 Model (Levels 1, 2, and 3) for Vectispire 2.0.0 — Rust Control Plane, Dioxus 0.7 WASM UI, Remote Agent, and Offline Verifier" {

    model {
        analyst = person "Security Analyst / Admin" "Monitors posture, triages findings under four-eyes, manages checklists, compliance policies, and administration."
        developer = person "Software Developer" "Inspects repository/container findings and remediates vulnerabilities."
        auditor = person "Auditor" "Reviews audit trail, scan coverage, compliance evidence bundles, and verifies signed exports offline."
        ciPipeline = person "CI/CD Pipeline" "Evaluates Quality Gate verdicts (POST /api/v1/gate), triggers scans, and imports SARIF/SBOM/coverage artifacts."

        vectispire = softwareSystem "Vectispire Platform 2.0.0" "Application Security Posture Management (ASPM) & Compliance Control Plane in Rust + Dioxus 0.7." {
            webApp = container "Dioxus 0.7 WASM UI" "Single-origin WebAssembly application built from vectispire-contracts and vectispire-kernel (never domain or sqlx)." "Dioxus 0.7 / Rust (wasm32-unknown-unknown)" "Web Browser"

            apiApp = container "Rust Control Plane (vectispire-server)" "Axum HTTP API, request pipeline, auth/visibility, 22 supervised background jobs, built-in worker, and CLI subcommands." "Rust 2024 / Axum 0.8 / Tokio" "Rust Process" {
                c_kernel = component "vectispire-kernel" "Leaf vocabulary: Secret(Zeroizing), Lenient<T>, Instant, wire_enum!, digest, text, jackson_json." "Rust Crate (Shared)" "Shared"
                c_contracts = component "vectispire-contracts" "Wire DTOs, requests, and pure shared validators; adds zero crates to vectispire-kernel." "Rust Crate (Shared)" "Shared"
                c_crypto = component "vectispire-crypto" "AES-256-GCM SecretCipher, Keyring, Argon2id, Ed25519, X25519, ECDSA P-256, OIDC RS256, RFC 3161 DER." "Rust Crate (Shared)" "Shared"

                c_domain_platform = component "vectispire-domain-platform" "Pure domain band 1: accounts, roles, sessions, audit, agents, settings, plugins (57 modules)." "Rust Crate"
                c_domain_findings = component "vectispire-domain-findings" "Pure domain band 2: targets, scans, evidence, issues, inventory, imports, exports (42 modules)." "Rust Crate"
                c_domain_assessment = component "vectispire-domain-assessment" "Pure domain band 3: compliance, OWASP & ASVS 5.0, scorecards, posture, triage, reports (20 modules)." "Rust Crate"
                c_domain_delivery = component "vectispire-domain-delivery" "Pure domain band 4: checklists, notifications, tickets, forges, signed bundles (14 modules)." "Rust Crate"
                c_domain = component "vectispire-domain" "Code-free facade re-exporting all 133 top-level domain modules across the 4 ordered bands." "Rust Crate (Facade)" "Shared"

                c_storage = component "vectispire-storage" "Only sqlx 0.9 crate: typed queries, MySQL/PostgreSQL dialect rewriting, V1-V19 migrations, java_import." "Rust Crate"
                c_scanning = component "vectispire-scanning" "Shared scan runner: git/ssh clone, Docker & Kubernetes ContainerExecutor, memory budget, ASVS excerpts." "Rust Crate"

                c_pipeline = component "HTTP Pipeline & Auth" "pipeline.rs (class-isolated load shedding, ReadBy, detach / detach_future), Caller<R, A>, Visibility, CSP, Prometheus." "Server Module"
                c_routes = component "HTTP Routes & OpenAPI" "routes/* & openapi.rs: single router declaration generating contracts/openapi.json from handler signatures." "Server Module"
                c_services = component "Application Services" "extract -> service -> map orchestration (accounts_service, mfa_service, scim_service, imports_service, forges/service, checklists/service)." "Server Module"
                c_jobs = component "Supervised Background Jobs" "maintenance::JOBS (22 supervised jobs with Pulse heartbeat, spawn_in_slot, LeaseKeeper, BuiltInWorker, Reports)." "Server Module"
                c_egress = component "Pinned Outbound & Custody" "PinnedSender, OutboundGuard, PinnedCa, Vault Transit Kms, ClamAV clamd client, SIEM syslog TLS, lettre SMTP." "Server Module"
            }

            db = container "Database Engine" "Stores targets, scans, findings, issues, triage history, checklists, ASVS 5.0 assessments, audit chain, and anchors (V1-V19)." "MySQL 8.4 LTS / 9.x or PostgreSQL 17 / 19" "Database"
            scannerRuntime = container "Container Runtime (Docker / Kubernetes)" "Runs isolated ephemeral scanner and report-plugin containers (cap_drop ALL, non-root, read-only root, network off by default)." "Docker Engine or Kubernetes Pods" "Container Engine"
            agent = container "Vectispire Remote Agent (vectispire-agent)" "Standalone polling worker: HTTP long-polling, X25519 credential unsealing, Ed25519 result attestation, settle() cleanup; never links storage." "Rust 2024 Binary" "Standalone Agent"
            verifier = container "Offline Auditor Verifier (vectispire-verify)" "Standalone binary & CLI subcommand verifying signed exports, evidence bundles, audit chains, and RFC 3161 tokens offline." "Rust 2024 Binary" "Offline Tool"
        }

        threatFeeds = softwareSystem "External Threat Feeds & Forges" "CISA KEV, FIRST EPSS, endoflife.date, GitHub/GitLab forges, and upstream rule catalogues."
        webhooks = softwareSystem "Notifications, Trackers & SIEM" "Webhooks, Slack/Teams/Discord, SMTP mail relays, Jira/GitLab/GitHub/ServiceNow, and SIEM HTTP/syslog."
        vault = softwareSystem "HashiCorp Vault Transit" "Optional external key custody (transit encrypt/decrypt and token renewal)."
        clamav = softwareSystem "ClamAV (clamd)" "Optional malware scanning daemon screening every uploaded file before parsing or storage."
        tsa = softwareSystem "RFC 3161 TSA" "Optional external time-stamping authority anchoring the audit chain head."
        modelReview = softwareSystem "Model Review Endpoint" "Optional advisory Ollama or OpenAI-compatible API (InternalRequired by default; pinned egress)."
        idp = softwareSystem "Identity Provider (OIDC / SCIM)" "External OpenID Connect issuer and SCIM 2.0 directory."

        # Level 1 & 2 Relationships
        analyst -> webApp "Uses for triage, checklists, compliance, and administration" "HTTPS"
        developer -> webApp "Inspects findings and remediates vulnerabilities" "HTTPS"
        ciPipeline -> apiApp "Evaluates Quality Gate verdicts & uploads SARIF/SBOMs" "HTTPS (API Key)"
        idp -> apiApp "Authenticates users (OIDC) & provisions accounts/teams (SCIM 2.0)" "HTTPS"
        auditor -> apiApp "Reads audit trail, coverage, and exports signed dossier" "HTTPS"
        auditor -> verifier "Verifies exported zips, manifests, and audit chains offline" "CLI / Pinned Public Key"

        webApp -> apiApp "Calls /api/v1 using shared vectispire-contracts types" "JSON / HTTPS (same origin)"
        apiApp -> db "Executes typed queries & V1-V19 migrations" "sqlx 0.9 (TLS)"
        apiApp -> scannerRuntime "Runs built-in worker scans & signed report plugins" "Docker Socket Proxy"
        apiApp -> threatFeeds "Fetches KEV, EPSS, EOL, rule catalogues, and forge metadata" "Pinned HTTPS (OutboundGuard)"
        apiApp -> webhooks "Sends outbox notifications, tracker updates, mail, and SIEM events" "Pinned HTTPS / STARTTLS / Syslog TLS"
        apiApp -> vault "Seals/opens secrets & tends Transit token" "Pinned HTTPS (Vault Transit)"
        apiApp -> clamav "Screens uploads before parsing/storing" "zINSTREAM (InternalRequired)"
        apiApp -> tsa "Anchors audit chain head" "Pinned HTTPS (RFC 3161)"
        apiApp -> modelReview "Sends finding facts or sealed ASVS excerpts when enabled" "Pinned HTTPS (OutboundGuard)"

        agent -> apiApp "Claims scans & submits Ed25519-signed results with sanitized command evidence" "HTTPS /api/v1/agent/* (Agent Key)"
        agent -> scannerRuntime "Executes ephemeral scanner containers/pods" "Docker API or Kubernetes Pods"

        # Level 3 Component Dependencies (Control Plane & 14-Crate Workspace)
        c_contracts -> c_kernel "depends on"
        c_crypto -> c_kernel "depends on"
        c_domain_findings -> c_domain_platform "depends on"
        c_domain_assessment -> c_domain_findings "depends on"
        c_domain_delivery -> c_domain_assessment "depends on"
        c_domain -> c_domain_platform "re-exports"
        c_domain -> c_domain_findings "re-exports"
        c_domain -> c_domain_assessment "re-exports"
        c_domain -> c_domain_delivery "re-exports"
        c_storage -> c_domain "depends on"
        c_scanning -> c_domain "depends on"

        c_pipeline -> c_routes "admits & detaches"
        c_routes -> c_services "extract -> service -> map"
        c_services -> c_domain "evaluates rules & lifecycles"
        c_services -> c_crypto "seals, hashes & verifies"
        c_services -> c_storage "reads & writes transactions"
        c_services -> c_egress "sends guarded outbound requests"
        c_jobs -> c_storage "claims & updates rows"
        c_jobs -> c_scanning "runs built-in scans & reports"
        c_jobs -> c_egress "delivers outbox, SIEM, TSA & Vault renewal"
        c_storage -> db "sqlx 0.9 queries"
        c_scanning -> scannerRuntime "ContainerExecutor"
        c_egress -> threatFeeds "PinnedSender"
        c_egress -> webhooks "PinnedSender / lettre / syslog"
        c_egress -> vault "Transit client"
        c_egress -> clamav "clamd client"
        c_egress -> tsa "RFC 3161 client"
        c_egress -> modelReview "PinnedSender (InternalRequired)"
    }

    views {
        systemContext vectispire "SystemContext" {
            include *
            autoLayout tb
            description "Level 1: System Context Diagram for Vectispire 2.0.0"
        }

        container vectispire "Containers" {
            include *
            autoLayout tb
            description "Level 2: Container Diagram (Dioxus 0.7 WASM UI, Axum Control Plane, Database, Agent, Scanners, Offline Verifier)"
        }

        component apiApp "Components" {
            include *
            autoLayout tb
            description "Level 3: Control Plane Components & 14-Crate Workspace Boundaries"
        }

        styles {
            element "Person" {
                background #08427b
                color #ffffff
                shape Person
            }
            element "Software System" {
                background #1168bd
                color #ffffff
            }
            element "Container" {
                background #438dd5
                color #ffffff
            }
            element "Component" {
                background #85bbf0
                color #000000
            }
            element "Shared" {
                background #dde9f7
                color #000000
            }
            element "Database" {
                shape Cylinder
            }
        }
    }
}
