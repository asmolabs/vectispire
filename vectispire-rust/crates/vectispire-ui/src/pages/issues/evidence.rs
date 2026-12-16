//! Scanner raw output card, JSON clipboard copy bar, and raw preview formatting on an issue page.

use super::super::downloads::reads_documents;
use super::super::project_checklist::{DownloadHref, save_href};
use super::super::scan_evidence::offers_evidence;
use super::super::{Loaded, RouteLink, failure_text, use_api};
use crate::api::{Api, scan_tool_output};
use crate::app::Route;
use crate::i18n::scan_evidence::Words as ScanWords;
use crate::i18n::{Lang, Text, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::issue_view::{IssueDetail as IssueDetailView, IssueView};
use vectispire_contracts::scan_evidence::EvidenceTool;
use vectispire_contracts::scan_evidence_bundle::ScanProvenance;

/// Inline preview ceiling: larger raw outputs stay available via the download link without freezing the tab.
const MAX_INLINE_RAW_BYTES: usize = 512 * 1024;

/// The most recent scan where `detail` appeared: `last_seen_scan_id`, falling back to its newest sighting.
#[must_use]
pub fn latest_issue_scan(detail: &IssueDetailView) -> Option<i64> {
    detail
        .issue
        .last_seen_scan_id
        .or_else(|| detail.sightings.first().map(|s| s.scan_id))
}

/// The built-in scanner (`syft`, `grype`, `gitleaks`, `semgrep`, `checkov`) that reported `issue`, if any.
#[must_use]
pub fn issue_scanner_tool(issue: &IssueView) -> Option<EvidenceTool> {
    issue.source.as_deref().and_then(EvidenceTool::from_wire)
}

/// What a fetched raw output looks like when viewed inline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawPreview {
    Text(String),
    TooLarge(usize),
    Binary,
}

impl RawPreview {
    /// Formats fetched bytes for inline display: valid UTF-8 up to [`MAX_INLINE_RAW_BYTES`], pretty-printed
    /// when valid JSON fits the same ceiling.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        if bytes.len() > MAX_INLINE_RAW_BYTES {
            return Self::TooLarge(bytes.len());
        }
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Self::Binary;
        };
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(text)
            && let Ok(pretty) = serde_json::to_string_pretty(&value)
            && pretty.len() <= MAX_INLINE_RAW_BYTES
        {
            return Self::Text(pretty);
        }
        Self::Text(text.to_owned())
    }
}

/// State of viewing or downloading one scanner's raw output on an issue page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawOutputState {
    Idle,
    Loading,
    DownloadReady {
        file: String,
        href: DownloadHref,
    },
    Viewed {
        file: String,
        href: DownloadHref,
        preview: RawPreview,
    },
    Failed(String),
}

/// One scanner's raw output card for the most recent scan that detected an issue — a pure component.
#[component]
pub fn IssueRawOutputCard(
    lang: Lang,
    scan: i64,
    tool: EvidenceTool,
    provenance: ScanProvenance,
    can_export: bool,
    can_read_sbom: bool,
    fetch: RawOutputState,
    on_view: EventHandler<()>,
    on_download: EventHandler<()>,
    on_hide: EventHandler<()>,
) -> Element {
    let l = lang;
    let missing = ScanWords::Missing.get(l);
    let scan_str = scan.to_string();
    let tool_name = tool.wire_name();
    let scan_link = rsx! {
        p {
            RouteLink { to: Route::ScanDetail { id: scan },
                {fill(ScanWords::IssueRawScanLink.get(l), &[("scan", &scan_str)])} }
        }
    };
    if !provenance.reported {
        return rsx! {
            p { class: "notice", role: "status", {ScanWords::NotReported.get(l)} }
            {scan_link}
        };
    }
    let Some(record) = provenance
        .tools
        .iter()
        .rfind(|entry| entry.tool == tool_name)
    else {
        return rsx! {
            p { class: "notice", role: "status",
                {fill(ScanWords::IssueRawStepAbsent.get(l), &[("scan", &scan_str), ("tool", tool_name)])} }
            {scan_link}
        };
    };
    let busy = fetch == RawOutputState::Loading;
    let viewing = matches!(fetch, RawOutputState::Viewed { .. });
    let may_fetch = if tool == EvidenceTool::Syft {
        can_read_sbom
    } else {
        can_export && record.raw_kept
    };
    rsx! {
        p { class: "muted", {fill(ScanWords::IssueRawExplain.get(l), &[("scan", &scan_str), ("tool", &record.tool)])} }
        dl { class: "facts",
            dt { {ScanWords::ColTool.get(l)} }
            dd { "{record.tool}" }
            dt { {ScanWords::ColVersion.get(l)} }
            dd { {record.tool_version.clone().unwrap_or_else(|| missing.to_owned())} }
            dt { {ScanWords::ColExit.get(l)} }
            dd { {record.exit_code.map_or_else(|| ScanWords::Stopped.get(l).to_owned(), |code| code.to_string())} }
            if let Some(bytes) = record.raw_bytes {
                dt { {ScanWords::ColRaw.get(l)} }
                dd { {fill(ScanWords::RawKept.get(l), &[("bytes", &bytes.to_string())])} }
            }
            if let Some(sha) = &record.raw_sha256 {
                dt { "SHA-256" }
                dd { code { "{sha}" } }
            }
        }
        {scan_link}
        if tool == EvidenceTool::Syft {
            p { class: "muted", {ScanWords::IssueRawSbomHint.get(l)} }
        } else if !record.raw_kept {
            p { class: "notice", role: "status",
                {match &record.raw_absent_reason {
                    Some(reason) => fill(ScanWords::IssueRawNotKept.get(l), &[("tool", tool_name), ("scan", &scan_str), ("reason", reason)]),
                    None => fill(ScanWords::IssueRawNotKeptNoReason.get(l), &[("tool", tool_name), ("scan", &scan_str)]),
                }} }
        } else if !can_export {
            p { class: "muted", {ScanWords::IssueRawReserved.get(l)} }
        }
        if may_fetch {
            div { class: "actions",
                if viewing {
                    button { r#type: "button", class: "secondary", onclick: move |_| on_hide.call(()),
                        {ScanWords::IssueRawHide.get(l)} }
                } else {
                    button { r#type: "button", disabled: busy, onclick: move |_| on_view.call(()),
                        {ScanWords::IssueRawView.get(l)} }
                }
                button { r#type: "button", class: "secondary", disabled: busy, onclick: move |_| on_download.call(()),
                    {ScanWords::IssueRawDownload.get(l)} }
            }
            match fetch {
                RawOutputState::Idle => rsx! {},
                RawOutputState::Loading => rsx! { p { class: "muted", role: "status", {ScanWords::IssueRawLoading.get(l)} } },
                RawOutputState::Failed(message) => rsx! {
                    p { class: "error", role: "alert", {ScanWords::IssueRawLoadFailed.get(l)} " {message}" }
                },
                RawOutputState::DownloadReady { file, href } => rsx! {
                    p { class: "download", role: "status",
                        a { href: "{href}", download: "{file}", {fill(Text::ExportsSave.get(l), &[("file", &file)])} } }
                },
                RawOutputState::Viewed { file, href, preview } => rsx! {
                    p { class: "download", role: "status",
                        a { href: "{href}", download: "{file}", {fill(Text::ExportsSave.get(l), &[("file", &file)])} } }
                    match preview {
                        RawPreview::Text(text) => rsx! {
                            JsonCopy { key: "{scan}-{tool_name}", lang: l, text: text.clone() }
                            pre { tabindex: "0", role: "region", aria_label: ScanWords::IssueRawTitle.get(l), code { "{text}" } }
                        },
                        RawPreview::TooLarge(bytes) => rsx! {
                            p { class: "notice", role: "status",
                                {fill(ScanWords::IssueRawTooLargeInline.get(l), &[("bytes", &bytes.to_string())])} }
                        },
                        RawPreview::Binary => rsx! {
                            p { class: "notice", role: "status", {ScanWords::IssueRawInvalidUtf8.get(l)} }
                        },
                    }
                },
            }
        }
    }
}

/// Fetches provenance for `scan` and offers viewing or downloading `tool`'s raw output.
#[component]
pub(super) fn IssueScannerOutput(lang: Lang, scan: Option<i64>, tool: EvidenceTool) -> Element {
    let l = lang;
    let Some(scan) = scan else {
        return rsx! {
            section { class: "card", aria_labelledby: "issue-scanner-output",
                h2 { id: "issue-scanner-output", {ScanWords::IssueRawTitle.get(l)} }
                p { class: "notice", role: "status", {ScanWords::IssueRawNoScan.get(l)} }
            }
        };
    };
    let session = use_session();
    let api = use_context::<Api>();
    let provenance =
        use_api(move |api, token| async move { api.scan_provenance(&token, scan).await });
    let mut fetch = use_signal(|| RawOutputState::Idle);
    let role = session().map(|s| s.role());
    let can_export = offers_evidence(role);
    let can_read_sbom = reads_documents(role);
    let document = scan_tool_output(scan, tool);
    let mut take = move |view: bool| {
        fetch.set(RawOutputState::Loading);
        let api = api.clone();
        let token = Bearer::of(&session());
        let document = document.clone();
        spawn(async move {
            match api.document(&token, &document).await {
                Ok(bytes) => {
                    let href = save_href(&bytes);
                    let file = document.file;
                    if view {
                        let preview = RawPreview::of(&bytes);
                        fetch.set(RawOutputState::Viewed {
                            file,
                            href,
                            preview,
                        });
                    } else {
                        fetch.set(RawOutputState::DownloadReady { file, href });
                    }
                }
                Err(refused) => {
                    fetch.set(RawOutputState::Failed(failure_text(l, &refused.failure)));
                }
            }
        });
    };
    rsx! {
        section { class: "card", aria_labelledby: "issue-scanner-output",
            h2 { id: "issue-scanner-output", {ScanWords::IssueRawTitle.get(l)} }
            {Loaded::of(l, provenance).lead(ScanWords::LoadFailed.get(l))
                .show(|found| rsx! {
                    IssueRawOutputCard {
                        lang: l,
                        scan,
                        tool,
                        provenance: found.clone(),
                        can_export,
                        can_read_sbom,
                        fetch: fetch(),
                        on_view: { let mut take = take.clone(); move |()| take(true) },
                        on_download: move |()| take(false),
                        on_hide: move |()| fetch.set(RawOutputState::Idle),
                    }
                })}
        }
    }
}

/// How the last copy of the JSON went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonCopied {
    Done,
    Refused,
}

/// The copy button and what it says — a pure component.
#[component]
pub fn JsonCopyBar(lang: Lang, copied: Option<JsonCopied>, on_copy: EventHandler<()>) -> Element {
    let l = lang;
    let (class, said) = match copied {
        Some(JsonCopied::Done) => ("ok", Text::IssuesJsonCopied.get(l)),
        Some(JsonCopied::Refused) => ("warning", Text::IssuesJsonCopyRefused.get(l)),
        None => ("", ""),
    };
    rsx! {
        div { class: "actions",
            button { r#type: "button", onclick: move |_| on_copy.call(()), {Text::IssuesCopyJson.get(l)} }
            span { class: "{class}", role: "status", aria_live: "polite", "{said}" }
        }
    }
}

/// The copy of the issue's JSON through the browser's clipboard.
#[component]
pub(super) fn JsonCopy(lang: Lang, text: String) -> Element {
    let mut copied = use_signal(|| None::<JsonCopied>);
    let mut copy_task = use_signal(|| None::<dioxus::core::Task>);
    rsx! {
        JsonCopyBar { lang, copied: copied(),
            on_copy: move |()| {
                if let Some(previous) = copy_task.write().take() {
                    previous.cancel();
                }
                let text = text.clone();
                #[cfg(target_arch = "wasm32")]
                let had_message = copied.peek().is_some();
                copied.set(None);
                copy_task.set(Some(spawn(async move {
                    let ok = crate::clipboard::copy(text).await;
                    #[cfg(target_arch = "wasm32")]
                    if had_message {
                        crate::timer::sleep(50).await;
                    }
                    copied.set(Some(if ok {
                        JsonCopied::Done
                    } else {
                        JsonCopied::Refused
                    }));
                })));
            },
        }
    }
}
