//! "Transparency": what this installation runs, with what, how its scanners are isolated, and how to check what it
//! signs — the page an external auditor reads instead of asking for a shell on the host.
//!
//! **Everything comes from the server** (`GET /api/v1/transparency`), which reads it off the code: the page restates
//! no version, digest or limit, so it cannot drift from the binary it describes. The flow is the one fixed order of
//! a scan; it names steps, not values.

use super::words::day;
use super::{Loaded, use_api};
use crate::app::use_lang;
use crate::i18n::transparency::Words;
use crate::i18n::{Lang, fill};
use crate::page;
use dioxus::prelude::*;
use vectispire_contracts::api::{ScannerImage, Transparency as Facts, VulnerabilityDatabase};
use vectispire_contracts::scan_evidence::EvidenceTool;

/// Where the public key is served: unauthenticated, as a verifier on another machine fetches it.
const PUBLIC_KEY: &str = "/api/v1/crypto/public-key.pub";

fn role(lang: Lang, tool: EvidenceTool) -> &'static str {
    match tool {
        EvidenceTool::Syft => Words::RoleSyft,
        EvidenceTool::Grype => Words::RoleGrype,
        EvidenceTool::Gitleaks => Words::RoleGitleaks,
        EvidenceTool::Semgrep => Words::RoleSemgrep,
        EvidenceTool::Checkov => Words::RoleCheckov,
    }
    .get(lang)
}

/// `anchore/syft@sha256:e97e…` → the name, and the digest's first twelve characters: the full digest stays in the
/// title and in what is copied.
fn short_image(image: &str) -> (String, Option<String>) {
    match image.split_once("@sha256:") {
        Some((name, digest)) => (
            name.to_owned(),
            Some(format!(
                "sha256:{}",
                digest.chars().take(12).collect::<String>()
            )),
        ),
        None => (image.to_owned(), None),
    }
}

fn amount(lang: Lang, words: Words, count: impl ToString) -> String {
    fill(words.get(lang), &[("count", &count.to_string())])
}

/// The whole page from the server's answer — a pure component.
#[component]
pub fn TransparencyView(lang: Lang, facts: Facts) -> Element {
    let l = lang;
    let unknown = Words::Unknown.get(l);
    let commit = facts
        .build
        .commit
        .clone()
        .unwrap_or_else(|| unknown.to_owned());
    let short_commit: String = commit.chars().take(9).collect();
    let database = facts.database.version.clone().map_or_else(
        || facts.database.engine.clone(),
        |version| format!("{} {version}", facts.database.engine),
    );
    let isolation = facts.isolation.clone();
    let guarantees = facts.guarantees.clone();
    let analyses: Vec<ScannerImage> = facts
        .scanners
        .iter()
        .filter(|scanner| scanner.tool != EvidenceTool::Syft)
        .cloned()
        .collect();
    rsx! {
        section { class: "card transparency-installation",
            h2 { {Words::InstallationTitle.get(l)} }
            dl { class: "facts",
                div { dt { {Words::Version.get(l)} } dd { "{facts.build.version}" } }
                div { dt { {Words::Commit.get(l)} } dd { code { title: "{commit}", "{short_commit}" } } }
                div { dt { {Words::Schema.get(l)} } dd { "V{facts.schema_version}" } }
                div { dt { {Words::Database.get(l)} } dd { title: "{database}", "{database}" } }
                div { dt { {Words::AgentProtocol.get(l)} }
                    dd { if facts.agent_protocol.oldest == facts.agent_protocol.current {
                        "{facts.agent_protocol.current}"
                    } else {
                        "{facts.agent_protocol.oldest} \u{2192} {facts.agent_protocol.current}"
                    } }
                }
            }
        }
        section { class: "card transparency-flow",
            h2 { {Words::FlowTitle.get(l)} }
            ol { class: "scan-flow",
                li { strong { {Words::StepClone.get(l)} } small { {Words::StepCloneDef.get(l)} } }
                li { strong { {Words::StepSbom.get(l)} } small { "Syft \u{b7} " {Words::StepSbomDef.get(l)} } }
                li { class: "parallel",
                    strong { {Words::StepAnalyses.get(l)} }
                    ul {
                        for scanner in analyses {
                            li { key: "{scanner.tool.wire_name()}",
                                span { class: "tool", "{tool_name(scanner.tool)}" }
                                small { {role(l, scanner.tool)} }
                            }
                        }
                    }
                }
                li { strong { {Words::StepFingerprint.get(l)} } small { {Words::StepFingerprintDef.get(l)} } }
                li { strong { {Words::StepTriage.get(l)} } small { {Words::StepTriageDef.get(l)} } }
                li { strong { {Words::StepGate.get(l)} } small { {Words::StepGateDef.get(l)} } }
                li { strong { {Words::StepEvidence.get(l)} } small { {Words::StepEvidenceDef.get(l)} } }
            }
            p { class: "hint", {Words::FlowNote.get(l)} }
        }
        section { class: "card flush transparency-scanners",
            h2 { {Words::ScannersTitle.get(l)} }
            div { class: "table-scroll",
                table { class: "scanners",
                    thead { tr {
                        th { class: "tool", {Words::ColTool.get(l)} }
                        th { class: "role", {Words::ColRole.get(l)} }
                        th { class: "image", {Words::ColImage.get(l)} }
                        th { class: "network", {Words::ColNetwork.get(l)} }
                    } }
                    tbody {
                        for scanner in facts.scanners.iter().cloned() {
                            {
                                let (name, digest) = short_image(&scanner.image);
                                rsx! {
                                    tr { key: "{scanner.tool.wire_name()}",
                                        td { strong { "{tool_name(scanner.tool)}" } }
                                        td { {role(l, scanner.tool)} }
                                        td { class: "image", title: "{scanner.image}",
                                            code { "{name}" }
                                            if let Some(digest) = digest { " " small { class: "muted", code { "{digest}\u{2026}" } } }
                                            " "
                                            if scanner.pinned {
                                                span { class: "tag severity-low", {Words::Pinned.get(l)} }
                                            } else {
                                                span { class: "tag severity-medium", {Words::Mirrored.get(l)} }
                                            }
                                        }
                                        td { class: "network",
                                            if scanner.downloads { {Words::DownloadsApart.get(l)} } else { {Words::Offline.get(l)} }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            p { class: "hint", {Words::ImagesNote.get(l)} }
            {database_line(l, facts.vulnerability_database.clone())}
        }
        section { class: "card transparency-isolation",
            h2 { {Words::IsolationTitle.get(l)} }
            ul { class: "guards",
                if !isolation.network { li { {Words::NoNetwork.get(l)} } }
                if isolation.read_only_root { li { {Words::ReadOnlyRoot.get(l)} } }
                li { {fill(Words::CapabilitiesDropped.get(l), &[("caps", &isolation.capabilities_dropped.join(", "))])} }
                if isolation.no_new_privileges { li { {Words::NoNewPrivileges.get(l)} } }
                if !isolation.docker_socket { li { {Words::NoDockerSocket.get(l)} } }
            }
            dl { class: "facts",
                div { dt { {Words::Memory.get(l)} } dd { {amount(l, Words::Mebibytes, isolation.memory_mib)} } }
                div { dt { {Words::Processes.get(l)} } dd { "{isolation.processes}" } }
                div { dt { {Words::Timeout.get(l)} } dd { {amount(l, Words::Minutes, isolation.timeout_minutes)} } }
                div { dt { {Words::Scratch.get(l)} } dd { {amount(l, Words::Mebibytes, isolation.scratch_mib)} } }
            }
            p { class: "hint", {Words::IsolationNote.get(l)} }
        }
        section { class: "card transparency-verify",
            h2 { {Words::VerifyTitle.get(l)} }
            p { {Words::VerifyText.get(l)} }
            pre { code { "vectispire-verify evidence.zip --key vectispire-signing-key.pub" } }
            p { class: "hint", {Words::VerifyExit.get(l)} }
            a { class: "button", href: PUBLIC_KEY, download: "vectispire-signing-key.pub", {Words::PublicKey.get(l)} }
        }
        section { class: "card transparency-guarantees",
            h2 { {Words::GuaranteesTitle.get(l)} }
            dl { class: "facts",
                div { dt { {Words::SecretsAtRest.get(l)} } dd { "{guarantees.secrets_at_rest}" } }
                div { dt { {Words::Passwords.get(l)} } dd { "{guarantees.passwords}" } }
                div { dt { {Words::Signing.get(l)} } dd { "{guarantees.document_signing}" } }
                div { dt { {Words::Retention.get(l)} }
                    dd { if guarantees.evidence_retention_days > 0 {
                        {amount(l, Words::RetentionDays, guarantees.evidence_retention_days)}
                    } else {
                        {Words::RetentionForever.get(l)}
                    } }
                }
                div { dt { {Words::Asvs.get(l)} } dd { {Words::AsvsLevel.get(l)} } }
            }
        }
    }
}

/// The matcher's database as the newest scan read it: when it was built, how old that is now, and which scan read
/// it. Older than a week is flagged: grype's own feed is rebuilt daily, so a week means an executor stopped updating.
fn database_line(lang: Lang, seen: Option<VulnerabilityDatabase>) -> Element {
    let l = lang;
    let Some(seen) = seen else {
        return rsx! { p { class: "vulnerability-database", strong { {Words::DatabaseTitle.get(l)} } " \u{b7} " {Words::DatabaseNone.get(l)} } };
    };
    let used = fill(
        Words::DatabaseUsed.get(l),
        &[
            ("day", &day(seen.used_at)),
            (
                "version",
                seen.grype_version
                    .as_deref()
                    .unwrap_or(Words::Unknown.get(l)),
            ),
        ],
    );
    let age = seen
        .built
        .zip(page::now())
        .map(|(built, now)| (now.unix_millis() - built.unix_millis()).max(0) / 86_400_000);
    rsx! {
        p { class: "vulnerability-database",
            strong { {Words::DatabaseTitle.get(l)} }
            " \u{b7} "
            if let Some(built) = seen.built {
                {fill(Words::DatabaseBuilt.get(l), &[("day", &day(built))])}
                if let Some(age) = age {
                    " ("
                    if age == 0 { {Words::DatabaseToday.get(l)} } else { {amount(l, Words::DatabaseAge, age)} }
                    ")"
                    if age > 7 { " " span { class: "tag severity-medium", {Words::DatabaseStale.get(l)} } }
                }
            } else {
                {Words::DatabaseUndated.get(l)}
            }
            ", {used}"
        }
    }
}

/// A tool's name as its authors write it.
const fn tool_name(tool: EvidenceTool) -> &'static str {
    match tool {
        EvidenceTool::Syft => "Syft",
        EvidenceTool::Grype => "Grype",
        EvidenceTool::Gitleaks => "Gitleaks",
        EvidenceTool::Semgrep => "Semgrep",
        EvidenceTool::Checkov => "Checkov",
    }
}

#[component]
pub fn Transparency() -> Element {
    let l = use_lang()();
    let facts = use_api(|api, token| async move { api.transparency(&token).await });
    rsx! {
        section { class: "transparency",
            div { class: "page-head",
                div {
                    h1 { {Words::Menu.get(l)} }
                    p { class: "subtitle", {Words::Subtitle.get(l)} }
                }
            }
            {Loaded::of(l, facts).lead(Words::LoadFailed.get(l)).show(|facts| rsx! {
                TransparencyView { lang: l, facts: facts.clone() }
            })}
        }
    }
}
