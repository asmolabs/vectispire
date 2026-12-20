//! The transparency screen renders the server's answer in both languages with no browser (`dioxus-ssr`): the
//! installation, the scan's flow, each scanner by digest, how every container is closed, how to check a signature,
//! and the vulnerability database the newest scan read.

#![allow(clippy::expect_used)]

use dioxus::prelude::*;
use vectispire_domain::api::{
    BuildIdentity, DatabaseIdentity, Guarantees, ProtocolRange, ScannerImage, ScannerIsolation,
    Transparency, VulnerabilityDatabase,
};
use vectispire_domain::scan_evidence::EvidenceTool;
use vectispire_kernel::instant::Instant;
use vectispire_ui::i18n::Lang;
use vectispire_ui::pages::TransparencyView;

fn facts(database: Option<VulnerabilityDatabase>, mirrored: bool) -> Transparency {
    let scanner = |tool: EvidenceTool, name: &str| ScannerImage {
        tool,
        image: if mirrored && tool == EvidenceTool::Semgrep {
            "registry.internal/semgrep:1.99".to_owned()
        } else {
            format!("{name}@sha256:{}", "e97e20b6".repeat(8))
        },
        pinned: !(mirrored && tool == EvidenceTool::Semgrep),
        downloads: tool == EvidenceTool::Grype,
    };
    Transparency {
        build: BuildIdentity {
            version: "2.0.0".into(),
            commit: Some("1a55b4b56e2f0000000000000000000000000000".into()),
        },
        schema_version: 18,
        database: DatabaseIdentity {
            engine: "mysql".into(),
            version: Some("8.4.3".into()),
        },
        agent_protocol: ProtocolRange {
            oldest: 1,
            current: 1,
        },
        scanners: vec![
            scanner(EvidenceTool::Syft, "anchore/syft"),
            scanner(EvidenceTool::Grype, "anchore/grype"),
            scanner(EvidenceTool::Gitleaks, "zricethezav/gitleaks"),
            scanner(EvidenceTool::Semgrep, "semgrep/semgrep"),
            scanner(EvidenceTool::Checkov, "bridgecrew/checkov"),
        ],
        isolation: ScannerIsolation {
            network: false,
            read_only_root: true,
            capabilities_dropped: vec!["ALL".into()],
            no_new_privileges: true,
            memory_mib: 2048,
            processes: 512,
            timeout_minutes: 15,
            scratch_mib: 512,
            docker_socket: false,
        },
        vulnerability_database: database,
        guarantees: Guarantees {
            secrets_at_rest: "AES-256-GCM".into(),
            passwords: "Argon2id".into(),
            document_signing: "ECDSA P-256 / SHA-256".into(),
            evidence_retention_days: 400,
        },
    }
}

#[derive(Props, Clone, PartialEq)]
struct HostProps {
    lang: Lang,
    facts: Transparency,
}

#[allow(non_snake_case)]
fn Host(props: HostProps) -> Element {
    rsx! { TransparencyView { lang: props.lang, facts: props.facts } }
}

fn render(lang: Lang, facts: Transparency) -> String {
    let mut dom = VirtualDom::new_with_props(Host, HostProps { lang, facts });
    dom.rebuild_in_place();
    dioxus_ssr::render(&dom).replace("&#39;", "'")
}

/// Every part of the page is there, in French, each value from the answer — the commit cut to nine characters, the
/// digest to twelve, both whole in their titles.
#[test]
fn the_page_says_what_runs_how_it_is_closed_and_how_to_check_it() {
    let html = render(Lang::Fr, facts(None, false));
    for expected in [
        "Cette installation",
        "1a55b4b56<",
        "V18",
        "mysql 8.4.3",
        "Déroulement d'une analyse",
        "Gitleaks",
        "Contrôle l'infrastructure as code",
        "anchore/syft",
        "sha256:e97e20b6e97e",
        "digest épinglé",
        "télécharge sa base dans une exécution à part",
        "Aucun réseau",
        "Capacités retirées : ALL",
        "2048 Mio",
        "15 min",
        "vectispire-verify",
        "/api/v1/crypto/public-key.pub",
        "AES-256-GCM",
        "400 jours",
        "Aucune analyse n'a encore indiqué quelle base elle a lue.",
    ] {
        assert!(html.contains(expected), "{expected}: {html}");
    }
    assert!(!html.contains("remplacée par cette installation"), "{html}");
}

/// A mirrored image is named as the deployment set it, and no longer called the pin.
#[test]
fn a_mirrored_image_says_so() {
    let html = render(Lang::En, facts(None, true));
    assert!(html.contains("registry.internal/semgrep:1.99"), "{html}");
    assert_eq!(
        html.matches("replaced by this installation").count(),
        1,
        "{html}"
    );
}

/// The database the newest scan read: its build day and which scan read it; a database a year old is flagged.
#[test]
fn the_vulnerability_database_is_dated_and_an_old_one_flagged() {
    let built = Instant::utc(2025, 1, 14, 1, 31, 43).expect("instant");
    let used = Instant::utc(2025, 1, 15, 9, 0, 0).expect("instant");
    let html = render(
        Lang::Fr,
        facts(
            Some(VulnerabilityDatabase {
                built: Some(built),
                used_at: used,
                grype_version: Some("0.87.0".into()),
            }),
            false,
        ),
    );
    for expected in [
        "Base de vulnérabilités",
        "Construite le 2025-01-14",
        "lue par la dernière analyse, le 2025-01-15 (Grype 0.87.0)",
        "plus d'une semaine",
    ] {
        assert!(html.contains(expected), "{expected}: {html}");
    }
}
