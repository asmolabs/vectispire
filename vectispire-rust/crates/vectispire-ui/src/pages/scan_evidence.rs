//! How a scan was made, on its page (decision 0049 §4): the **Provenance** card, read by anybody who sees the
//! scan, and **Download evidence**, the signed zip, offered only to the roles the route serves it to.
//!
//! **A scan whose executor reported nothing is not a scan where nothing ran.** `reported: false` comes with no
//! tools because nothing was recorded — an agent older than the record, a scan from before it — and the card
//! says exactly that; an empty table there would read as "no scanner ran", the claim an auditor would take
//! away and the one the record cannot support.
//!
//! The zip is read with the session, then handed to the browser to save: a link to the route would carry no
//! session.

use super::failure_text;
use super::project_checklist::{DownloadHref, save_href};
use super::{Loaded, use_api};
use crate::api::Api;
use crate::charts;
use crate::i18n::scan_evidence::Words;
use crate::i18n::{Lang, Text, fill};
use crate::icons::{Glyph, Icon};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use serde_json::Value;
use vectispire_contracts::project_export::may_export;
use vectispire_contracts::role::Role;
use vectispire_contracts::scan_evidence_bundle::{ScanProvenance, ToolProvenance, file_name};

/// Whether the page offers the evidence bundle: the server's own rule for a project's export, asked of the
/// signed-in role, so the button is offered exactly where the route answers. A button the governor would be
/// refused 403 on is a promise the page cannot keep; one hidden from an auditor withholds the proof they came
/// for. Signed out, nothing.
#[must_use]
pub fn offers_evidence(role: Option<Role>) -> bool {
    role.is_some_and(may_export)
}

/// What the download is doing: nothing yet, reading the zip, ready to save, or refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceSave {
    Idle,
    Preparing,
    Ready { file: String, href: DownloadHref },
    Failed(String),
}

/// How the scan was made, read as the page opens — under what it found: the detail of every scanner's run.
#[component]
pub fn ScanMade(lang: Lang, scan: i64) -> Element {
    let l = lang;
    let provenance =
        use_api(move |api, token| async move { api.scan_provenance(&token, scan).await });
    rsx! {
        section { class: "card", aria_labelledby: "scan-provenance",
            h2 { id: "scan-provenance", {Words::Title.get(l)} }
            {Loaded::of(l, provenance).lead(Words::LoadFailed.get(l))
                .show(|found| rsx! { ProvenanceCard { lang: l, provenance: found.clone() } })}
        }
    }
}

/// The evidence's download, for a role that may take it; nothing for another. Above the occurrences: under them
/// and the provenance, it was past two screens of scrolling.
#[component]
pub fn ScanEvidence(lang: Lang, scan: i64) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let mut save = use_signal(|| EvidenceSave::Idle);
    let offered = offers_evidence(session().map(|s| s.role()));
    let take = move |()| {
        save.set(EvidenceSave::Preparing);
        let api = api.clone();
        let token = Bearer::of(&session());
        spawn(async move {
            match api.scan_evidence(&token, scan).await {
                Ok(bytes) => save.set(EvidenceSave::Ready {
                    file: file_name(scan),
                    href: save_href(&bytes),
                }),
                Err(refused) => save.set(EvidenceSave::Failed(failure_text(l, &refused.failure))),
            }
        });
    };
    rsx! {
        if offered {
            section { class: "card evidence", aria_labelledby: "scan-evidence",
                h2 { id: "scan-evidence", Icon { glyph: Glyph::Shield } {Words::EvidenceTitle.get(l)} }
                EvidenceDownload { lang: l, save: save(), on_take: take }
            }
        }
    }
}

/// The provenance itself — a pure component: what was cloned or pulled, then each scanner's run, or why none
/// is recorded.
#[component]
pub fn ProvenanceCard(lang: Lang, provenance: ScanProvenance) -> Element {
    let l = lang;
    let missing = Words::Missing.get(l);
    rsx! {
        crate::pages::Explained { lang: l, class: "muted", text: Words::Explain.get(l).to_owned() }
        dl { class: "facts",
            // The target's kind decides which of the two is the fact: a repository has no image digest, and
            // saying "not reported" for it would suggest one was expected.
            if provenance.target_kind == "container" {
                dt { {Words::ImageDigest.get(l)} }
                dd { code { {provenance.image_digest.clone().unwrap_or_else(|| missing.to_owned())} } }
            } else {
                dt { {Words::Commit.get(l)} }
                dd { code { {provenance.scanned_commit.clone().unwrap_or_else(|| missing.to_owned())} } }
            }
        }
        if !provenance.reported {
            p { class: "notice", role: "status", {Words::NotReported.get(l)} }
        } else if provenance.tools.is_empty() {
            p { class: "notice", {Words::NoTool.get(l)} }
        } else {
            RunTimeline { lang: l, tools: provenance.tools.clone() }
            ul { class: "runs", aria_label: Words::Title.get(l),
                for (index, tool) in provenance.tools.iter().enumerate() {
                    ToolRun { key: "{index}", lang: l, tool: tool.clone() }
                }
            }
        }
    }
}

/// One scanner's run: what a reader looks for on four short lines — the scanner and its exit, its image, its
/// times and output, the age of the database it read — and every recorded value whole in a fold. A table of
/// eight columns held it before: it scrolled sideways in its card, and Grype's database was a paragraph of JSON.
#[component]
fn ToolRun(lang: Lang, tool: ToolProvenance) -> Element {
    let l = lang;
    let missing = Words::Missing.get(l);
    let (name, _) = tool
        .image_ref
        .split_once('@')
        .unwrap_or((&tool.image_ref, ""));
    let exit = match tool.exit_code {
        Some(_) => "tag",
        None => "tag verdict-failing",
    };
    rsx! {
        li {
            p { class: "run-head",
                strong { "{tool.tool}" }
                span { class: "version", {tool.tool_version.clone().unwrap_or_else(|| fill(Words::VersionMissing.get(l), &[("missing", missing)]))} }
                span { class: "{exit}", {exit_of(l, &tool).1} }
            }
            p { class: "muted",
                code { "{name}" }
                " \u{b7} "
                match &tool.image_digest {
                    Some(digest) => rsx! { code { title: "{digest}", {short_digest(digest)} } },
                    None => rsx! { {fill(Words::DigestMissing.get(l), &[("missing", missing)])} },
                }
            }
            // To the second: a scanner's run is often shorter than a minute.
            p { class: "muted",
                {tool.started_at.display_seconds()} " \u{2192} " {tool.ended_at.display_seconds()}
                " \u{b7} " {raw_line(l, &tool)}
            }
            if let Some(built) = database_built(&tool.details) {
                p { class: "muted", {fill(Words::ReadDatabaseOf.get(l), &[("date", &built)])} }
            }
            details { class: "explain",
                summary { {Words::RunDetails.get(l)} span { class: "visually-hidden", " \u{b7} {tool.tool}" } }
                dl { class: "facts",
                    dt { {Words::ColImage.get(l)} }
                    dd { code { "{tool.image_ref}" } }
                    dt { {Words::ColDigest.get(l)} }
                    dd { code { {tool.image_digest.clone().unwrap_or_else(|| missing.to_owned())} } }
                    if let Some(sum) = &tool.raw_sha256 {
                        dt { {Words::RawSum.get(l)} }
                        dd { code { "{sum}" } }
                    }
                    for (index, (name, value)) in read_by(l, &tool.details).into_iter().enumerate() {
                        dt { key: "{index}", "{name}" }
                        dd { code { "{value}" } }
                    }
                }
            }
        }
    }
}

/// A digest's first twelve digits, the length a registry shows; the whole is on hover and in the fold.
fn short_digest(digest: &str) -> String {
    match digest.split_once(':') {
        Some((algorithm, sum)) if sum.chars().count() > 12 => {
            let head: String = sum.chars().take(12).collect();
            format!("{algorithm}:{head}\u{2026}")
        }
        _ => digest.to_owned(),
    }
}

/// The day Grype's vulnerability database was built, where its description says it — the first thing asked of a
/// scan that found nothing.
fn database_built(details: &serde_json::Map<String, Value>) -> Option<String> {
    let built = details
        .get("database")?
        .pointer("/status/built")?
        .as_str()?;
    Some(built.get(..10).unwrap_or(built).to_owned())
}

/// A run's exit as a bar's class and its words: zero, another code, or stopped before it exited.
fn exit_of(l: Lang, tool: &ToolProvenance) -> (&'static str, String) {
    match tool.exit_code {
        Some(0) => ("run exit-zero", fill(Words::Exit.get(l), &[("code", "0")])),
        Some(code) => (
            "run exit-other",
            fill(Words::Exit.get(l), &[("code", &code.to_string())]),
        ),
        None => ("run exit-stopped", Words::Stopped.get(l).to_owned()),
    }
}

/// The scanners' runs on one line of time each, from the scan's first start to its last end — drawn from the
/// recorded times alone. The figure's name says every run, its duration and its exit, for a reader who does not
/// see the bars; the runs below give the times to the second.
#[component]
pub fn RunTimeline(lang: Lang, tools: Vec<ToolProvenance>) -> Element {
    let l = lang;
    let Some(first) = tools.iter().map(|t| t.started_at).min() else {
        return rsx! {};
    };
    let seconds = |at: vectispire_kernel::instant::Instant| (at - first).as_seconds_f64();
    let runs: Vec<(f64, f64)> = tools
        .iter()
        .map(|t| (seconds(t.started_at), seconds(t.ended_at)))
        .collect();
    let total = runs.iter().map(|(_, end)| *end).fold(0.0_f64, f64::max);
    let (label, plot, row) = (104.0_f64, 440.0_f64, 30.0_f64);
    let bars = charts::timeline(&runs, plot);
    #[expect(clippy::cast_precision_loss)]
    let height = tools.len() as f64 * row + 22.0;
    let said: Vec<String> = tools
        .iter()
        .zip(&runs)
        .map(|(tool, (start, end))| {
            fill(
                Words::TimelineRun.get(l),
                &[
                    ("tool", &tool.tool),
                    ("duration", &charts::duration(end - start)),
                    ("exit", &exit_of(l, tool).1),
                ],
            )
        })
        .collect();
    let name = fill(
        Words::TimelineLabel.get(l),
        &[
            ("count", &tools.len().to_string()),
            ("total", &charts::duration(total)),
            ("runs", &said.join("; ")),
        ],
    );
    rsx! {
        figure { class: "timeline",
            figcaption { class: "visually-hidden", {Words::Timeline.get(l)} }
            svg { view_box: format!("0 0 640 {height:.0}"), role: "img", "aria-label": name,
                for (index, ((tool, (start, end)), (x, w))) in tools.iter().zip(&runs).zip(&bars).enumerate() {
                    {
                        #[expect(clippy::cast_precision_loss)]
                        let y = index as f64 * row;
                        let (class, _) = exit_of(l, tool);
                        rsx! {
                            g { key: "{index}",
                                text { class: "lane", x: "0", y: format!("{:.1}", y + 19.0), "{tool.tool}" }
                                rect { class: "track", x: "{label}", y: format!("{:.1}", y + 8.0), width: "{plot}", height: "14", rx: "4" }
                                rect { class: "{class} grow", x: format!("{:.1}", label + x), y: format!("{:.1}", y + 8.0),
                                    width: format!("{w:.1}"), height: "14", rx: "4" }
                                text { class: "took", x: "640", y: format!("{:.1}", y + 19.0), text_anchor: "end",
                                    {charts::duration(end - start)} }
                            }
                        }
                    }
                }
                text { class: "axis", x: "{label}", y: format!("{:.0}", height - 4.0), "0 s" }
                text { class: "axis", x: format!("{:.0}", label + plot), y: format!("{:.0}", height - 4.0), text_anchor: "end",
                    {charts::duration(total)} }
            }
            crate::pages::Explained { lang: l, class: "hint", text: Words::TimelineHint.get(l).to_owned() }
        }
    }
}

/// The download — a pure component: the button, what it gives, and where the zip stands.
#[component]
pub fn EvidenceDownload(lang: Lang, save: EvidenceSave, on_take: EventHandler<()>) -> Element {
    let l = lang;
    let busy = save == EvidenceSave::Preparing;
    rsx! {
        crate::pages::Explained { lang: l, class: "muted", text: Words::DownloadHint.get(l).to_owned() }
        div { class: "actions",
            button { r#type: "button", disabled: busy,
                onclick: move |_| on_take.call(()), {Words::Download.get(l)} }
        }
        match save {
            EvidenceSave::Idle => rsx! {},
            EvidenceSave::Preparing => rsx! { p { class: "muted", role: "status", {Text::ExportsPreparing.get(l)} } },
            EvidenceSave::Ready { file, href } => rsx! {
                p { class: "download", a { href: "{href}", download: "{file}", {fill(Text::ExportsSave.get(l), &[("file", &file)])} } }
            },
            EvidenceSave::Failed(message) => rsx! { p { class: "error", role: "alert", {Words::DownloadFailed.get(l)} " {message}" } },
        }
    }
}

/// Whether the output is kept, its size, or why not. The SBOM is kept, elsewhere: "not kept — kept as the scan's
/// SBOM" contradicted itself.
fn raw_line(l: Lang, tool: &ToolProvenance) -> String {
    match (tool.raw_kept, tool.raw_bytes, &tool.raw_absent_reason) {
        (true, Some(bytes), _) => fill(
            Words::RawKept.get(l),
            &[("size", &super::project_reports::size_words(l, Some(bytes)))],
        ),
        (true, None, _) => Words::RawKeptUnsized.get(l).to_owned(),
        (false, _, Some(reason)) if reason == KEPT_AS_SBOM => Words::RawIsSbom.get(l).to_owned(),
        (false, _, Some(reason)) => fill(Words::RawNotKept.get(l), &[("reason", reason)]),
        (false, _, None) => Words::RawNotKeptNoReason.get(l).to_owned(),
    }
}

/// The reason the server records for Syft's output (`vectispire-domain-findings`, `scan_evidence`).
const KEPT_AS_SBOM: &str = "Kept as the scan's SBOM, not stored twice.";

/// What else the run read — Grype's database, Semgrep's rules, Gitleaks' configuration — a line each, in the
/// record's order. What holds other objects is opened, down to a line for each of the innermost.
fn read_by(l: Lang, details: &serde_json::Map<String, Value>) -> Vec<(String, String)> {
    let mut lines = Vec::new();
    for (name, value) in details {
        let label = match name.as_str() {
            "database" => Words::ReadDatabase.get(l),
            "databaseGeneration" => Words::ReadGeneration.get(l),
            "rulesHash" => Words::ReadRules.get(l),
            "ruleTreeSha256" => Words::ReadRuleTree.get(l),
            "ruleTreeFiles" => Words::ReadRuleFiles.get(l),
            "configSha256" => Words::ReadConfig.get(l),
            "redactedFields" => Words::ReadRedacted.get(l),
            other => other,
        };
        open(label.to_owned(), value, &mut lines);
    }
    lines
}

fn open(name: String, value: &Value, lines: &mut Vec<(String, String)>) {
    match value {
        Value::Object(fields) if fields.values().any(Value::is_object) => {
            for (inner, value) in fields {
                open(format!("{name} \u{203a} {inner}"), value, lines);
            }
        }
        Value::Object(fields) => {
            let said: Vec<String> = fields
                .iter()
                .map(|(inner, value)| format!("{inner}: {}", plain(value)))
                .collect();
            lines.push((name, said.join(", ")));
        }
        other => lines.push((name, plain(other))),
    }
}

fn plain(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Array(items) => items.iter().map(plain).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::offers_evidence;
    use vectispire_contracts::role::Role;

    /// The button follows the route: every role that acts, and the auditor, take the zip; the platform governor,
    /// refused 403, and the audit reader, confined to the trail, are not offered it — nor is nobody.
    #[test]
    fn the_download_is_offered_to_the_roles_the_route_serves() {
        for role in [
            Role::Admin,
            Role::Ciso,
            Role::SecurityChampion,
            Role::User,
            Role::Auditor,
        ] {
            assert!(offers_evidence(Some(role)), "{role:?} takes the evidence");
        }
        for role in [Role::Superuser, Role::AuditReader] {
            assert!(!offers_evidence(Some(role)), "{role:?} is refused it");
        }
        assert!(!offers_evidence(None));
    }
}
