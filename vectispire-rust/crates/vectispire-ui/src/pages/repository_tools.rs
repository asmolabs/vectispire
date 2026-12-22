//! A repository's tools beside its row — Angular's dialogs of the repositories screen: the pipeline snippets that
//! scan and gate it from CI, the history of the reports its pipeline deposited (SARIF, coverage, tests), and the
//! scorecard badge a README can show — plus the outcome of "scan every repository".
//!
//! **The snippets are Angular's, byte for byte but for the release they pin**: the same images, the same CLI, the
//! same digest check before it runs. The CLI is the release's `vectispire-cli.sh` asset, run only at the digest
//! that release shipped; [`CLI_SCRIPT_SHA256`] is the digest of `scripts/vectispire-cli.sh` in this tree, and a
//! test fails when the two drift apart — the snippet copied from the next release would otherwise refuse to run in
//! someone else's pipeline, after the tag, where nothing here can see it.
//!
//! **A badge exists only if somebody published it**: it makes the grade readable by anyone holding its URL, so the
//! panel says so before the button, and a revocation takes the URL back.

use super::{Loaded, LoadedValue, failure_text, use_api};
use crate::api::Api;
use crate::clipboard::{CopyOutcome, copy};
use crate::i18n::projects::ProjectWords;
use crate::i18n::{Lang, fill};
use crate::session::{Bearer, use_session};
use dioxus::prelude::*;
use vectispire_contracts::imports::views::{
    CoverageImportView, SarifImportView, TestReportImportView,
};
use vectispire_contracts::scorecard::BadgeState;

/// The release this interface is, whose CLI the snippets download.
pub(super) const RELEASE: &str = env!("CARGO_PKG_VERSION");
/// The SHA-256 of `scripts/vectispire-cli.sh`, which the release publishes as its `vectispire-cli.sh` asset.
pub(super) const CLI_SCRIPT_SHA256: &str =
    "0397ab0375e60e4a9793e85a3aa95e2a61f1dec906df2522ab8011b29cce359a";

/// Where the release's CLI is downloaded from: the asset of this release's tag, never a branch.
#[must_use]
pub(super) fn cli_script_url() -> String {
    format!("https://github.com/asmolabs/vectispire/releases/download/v{RELEASE}/vectispire-cli.sh")
}

/// The identity the release workflow signs with — per tag, naming the workflow file, never the repository alone.
#[must_use]
pub(super) fn cli_signer() -> String {
    format!(
        "https://github.com/asmolabs/vectispire/.github/workflows/release.yml@refs/tags/v{RELEASE}"
    )
}

/// The CI the snippets are written for, in the order of Angular's tabs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CiPlatform {
    GitLab,
    GitHub,
    Bitbucket,
    Jenkins,
    Cli,
}

impl CiPlatform {
    pub const ALL: [Self; 5] = [
        Self::GitLab,
        Self::GitHub,
        Self::Bitbucket,
        Self::Jenkins,
        Self::Cli,
    ];

    #[must_use]
    pub const fn label(self, lang: Lang) -> &'static str {
        match self {
            Self::GitLab => ProjectWords::TabGitlab,
            Self::GitHub => ProjectWords::TabGithub,
            Self::Bitbucket => ProjectWords::TabBitbucket,
            Self::Jenkins => ProjectWords::TabJenkins,
            Self::Cli => ProjectWords::TabCli,
        }
        .get(lang)
    }
}

/// The snippet for `platform`, pointing at `origin` and scanning and gating `repository`.
#[must_use]
pub fn ci_snippet(platform: CiPlatform, origin: &str, repository: i64) -> String {
    let url = cli_script_url();
    let sha = CLI_SCRIPT_SHA256;
    let id = repository;
    match platform {
        CiPlatform::GitLab => format!(
            r#"# .gitlab-ci.yml
stages:
  - test
  - security-gate

vectispire-scan:
  stage: security-gate
  image: alpine:3.22
  variables:
    VECTISPIRE_URL: "{origin}"
    # VECTISPIRE_API_KEY in Settings > CI/CD > Variables (Masked & Protected): scopes scan and read,
    # restricted to this repository. Exit 1 is a red verdict, 2 a refusal or an unreachable server.
  before_script:
    - apk add --no-cache curl jq
  script:
    # The release's CLI, run only at the digest it shipped with; its cosign bundle is beside it (CLI tab).
    - curl -fsSL -o vectispire-cli.sh {url}
    - echo "{sha}  vectispire-cli.sh" | sha256sum -c -
    - chmod +x vectispire-cli.sh
    - ./vectispire-cli.sh scan --url "$VECTISPIRE_URL" --repo-id {id} --wait
    - ./vectispire-cli.sh gate --url "$VECTISPIRE_URL" --repo-id {id} --fail-on high
  rules:
    - if: '$CI_COMMIT_BRANCH == "main" || $CI_PIPELINE_SOURCE == "merge_request_event"'"#
        ),
        CiPlatform::GitHub => format!(
            r#"# .github/workflows/vectispire.yml
name: Vectispire Security Gate
on:
  push:
    branches: [ main, develop ]
  pull_request:
    branches: [ main ]

jobs:
  security-gate:
    name: Vectispire ASPM Quality Gate
    runs-on: ubuntu-latest
    steps:
      - name: Trigger Scan & Enforce Security Gate
        env:
          VECTISPIRE_URL: "{origin}"
          VECTISPIRE_API_KEY: ${{{{ secrets.VECTISPIRE_API_KEY }}}}
        run: |
          # The release's CLI, run only at the digest it shipped with; its cosign bundle is beside it (CLI tab).
          curl -fsSL -o vectispire-cli.sh {url}
          echo "{sha}  vectispire-cli.sh" | sha256sum -c -
          chmod +x vectispire-cli.sh
          ./vectispire-cli.sh scan --url "$VECTISPIRE_URL" --repo-id {id} --wait
          ./vectispire-cli.sh gate --url "$VECTISPIRE_URL" --repo-id {id} --fail-on high"#
        ),
        CiPlatform::Bitbucket => format!(
            r#"# bitbucket-pipelines.yml
image: alpine:3.22

pipelines:
  default:
    - step:
        name: Vectispire Security Gate
        script:
          - apk add --no-cache curl jq
          # The release's CLI, run only at the digest it shipped with; its cosign bundle is beside it (CLI tab).
          - curl -fsSL -o vectispire-cli.sh {url}
          - echo "{sha}  vectispire-cli.sh" | sha256sum -c -
          - chmod +x vectispire-cli.sh
          - ./vectispire-cli.sh scan --url "{origin}" --repo-id {id} --wait
          - ./vectispire-cli.sh gate --url "{origin}" --repo-id {id} --fail-on high"#
        ),
        CiPlatform::Jenkins => format!(
            r#"// Jenkinsfile
pipeline {{
    agent any
    environment {{
        VECTISPIRE_URL = '{origin}'
        VECTISPIRE_API_KEY = credentials('vectispire-api-key')
    }}
    stages {{
        stage('Security Gate') {{
            steps {{
                sh '''
                    # The release's CLI, run only at the digest it shipped with; its cosign bundle is beside it (CLI tab).
                    curl -fsSL -o vectispire-cli.sh {url}
                    echo "{sha}  vectispire-cli.sh" | sha256sum -c -
                    chmod +x vectispire-cli.sh
                    ./vectispire-cli.sh scan --url "$VECTISPIRE_URL" --repo-id {id} --wait
                    ./vectispire-cli.sh gate --url "$VECTISPIRE_URL" --repo-id {id} --fail-on high
                '''
            }}
        }}
    }}
}}"#
        ),
        CiPlatform::Cli => format!(
            r#"# Direct CLI execution
export VECTISPIRE_URL="{origin}"
export VECTISPIRE_API_KEY="<YOUR_API_KEY>"   # scopes scan and read, restricted to this repository

# 0. Download the release's CLI and its Sigstore bundle, verify, and only then run it —
#    never piped into sh, where the bytes execute as they arrive and nothing can be checked first
curl -fsSLO {url}
curl -fsSLO {url}.cosign.bundle
cosign verify-blob \
  --bundle vectispire-cli.sh.cosign.bundle \
  --certificate-identity "{signer}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  vectispire-cli.sh
#    and the digest the pipeline tabs pin, which is all a runner without cosign checks
echo "{sha}  vectispire-cli.sh" | sha256sum -c -
chmod +x vectispire-cli.sh

# 1. Trigger security scan and wait for completion
./vectispire-cli.sh scan --repo-id {id} --wait

# 2. Check Security Quality Gate
./vectispire-cli.sh gate --repo-id {id} --fail-on high

# 3. Download the SBOM of the latest completed scan, in Syft's native JSON
#    (for CycloneDX with VEX: GET /api/v1/cyclonedx/scans/<scan-id>/cyclonedx-vex.json, scope export)
./vectispire-cli.sh sbom --repo-id {id} --output ./vectispire-sbom.syft.json"#,
            signer = cli_signer()
        ),
    }
}

/// What a README pastes: the badge image, linking to the repositories screen.
#[must_use]
pub fn badge_markdown(origin: &str, url: &str) -> String {
    format!("[![Vectispire Security]({origin}{url})]({origin}/repositories)")
}

/// The snippets, one tab per CI, each with its copy button, its polite live status region, and the secret it
/// needs — a pure component. The page around it says whose repository it is.
#[component]
pub fn CicdView(
    lang: Lang,
    repository: i64,
    tab: CiPlatform,
    copied: Option<CopyOutcome>,
    on_tab: EventHandler<CiPlatform>,
    on_copy: EventHandler<String>,
) -> Element {
    let l = lang;
    let snippet = ci_snippet(tab, &crate::api::origin(), repository);
    let (status_class, status_said) = match copied {
        Some(CopyOutcome::Done) => ("ok", ProjectWords::Copied.get(l)),
        Some(CopyOutcome::Refused) => ("warning", ProjectWords::CopyRefused.get(l)),
        None => ("", ""),
    };
    rsx! {
        div { class: "views", role: "group", aria_label: ProjectWords::CicdTabs.get(l),
            for platform in CiPlatform::ALL {
                button { r#type: "button", key: "{platform:?}", aria_pressed: tab == platform,
                    onclick: move |_| on_tab.call(platform),
                    {platform.label(l)}
                }
            }
        }
        section { class: "card cicd",
            // Focusable and named: a reader on a keyboard scrolls a long snippet, and hears what it is.
            pre { class: "snippet", tabindex: "0", role: "region",
                aria_label: fill(ProjectWords::AriaSnippet.get(l), &[("platform", tab.label(l))]),
                code { "{snippet}" } }
            div { class: "actions",
                button { r#type: "button", onclick: { let snippet = snippet.clone(); move |_| on_copy.call(snippet.clone()) },
                    {if copied == Some(CopyOutcome::Done) { ProjectWords::Copied } else { ProjectWords::Copy }.get(l)}
                }
                span { class: "{status_class}", role: "status", aria_live: "polite", "{status_said}" }
            }
            p { class: "notice",
                strong { {ProjectWords::ConfigRequired.get(l)} } " " {ProjectWords::CreateMaskedVariable.get(l)} " " code { "VECTISPIRE_API_KEY" } " "
                {ProjectWords::PipelineVariableHelp.get(l)} " " em { {ProjectWords::ApiKeys.get(l)} } {ProjectWords::OfVectispire.get(l)}
            }
        }
    }
}

/// A repository's name for a page's title, from the list the reader sees: a list that fails leaves the title
/// without it, as the API surface's does.
fn use_repository_name(id: i64) -> impl Fn() -> Option<String> + Copy {
    let repositories = use_api(|api, token| async move { api.repositories(&token).await });
    move || {
        repositories.loaded().and_then(|found| {
            found
                .into_iter()
                .find(|r| r.id == id)
                .map(|r| r.display_name)
        })
    }
}

/// A repository page's head: the way back to the list, the title and whose it is, and what it is for.
#[component]
fn RepositoryPageHead(
    lang: Lang,
    title: String,
    name: Option<String>,
    subtitle: String,
) -> Element {
    let l = lang;
    rsx! {
        p { class: "back", super::RouteLink { to: crate::app::Route::Repositories {}, "\u{2190} " {crate::i18n::Text::MenuRepositories.get(l)} } }
        div { class: "page-head",
            div {
                h1 { "{title}" if let Some(name) = name { " " span { class: "muted", "\u{2014} {name}" } } }
                p { class: "subtitle", "{subtitle}" }
            }
        }
    }
}

/// `/repositories/:id/ci`: the snippets that scan and gate the repository from its pipeline. A page, not a panel
/// over the list: it is read at length, copied from, and worth a link.
#[component]
pub fn RepositoryCicdPage(id: i64) -> Element {
    let l = crate::app::use_lang()();
    let name = use_repository_name(id);
    let mut tab = use_signal(|| CiPlatform::GitLab);
    let mut copied = use_signal(|| None::<CopyOutcome>);
    let mut copy_task = use_signal(|| None::<dioxus::core::Task>);
    rsx! {
        section { class: "repository-cicd",
            RepositoryPageHead { lang: l, title: ProjectWords::CicdTitle.get(l).to_owned(), name: name(),
                subtitle: ProjectWords::PipelineHelp.get(l).to_owned() }
            CicdView {
                lang: l,
                repository: id,
                tab: tab(),
                copied: copied(),
                on_tab: move |platform| {
                    if let Some(previous) = copy_task.write().take() {
                        previous.cancel();
                    }
                    tab.set(platform);
                    copied.set(None);
                },
                on_copy: move |snippet: String| {
                    if let Some(previous) = copy_task.write().take() {
                        previous.cancel();
                    }
                    #[cfg(target_arch = "wasm32")]
                    let had_message = copied.peek().is_some();
                    copied.set(None);
                    copy_task.set(Some(spawn(async move {
                        let ok = copy(snippet).await;
                        #[cfg(target_arch = "wasm32")]
                        if had_message {
                            crate::timer::sleep(50).await;
                        }
                        copied.set(Some(if ok {
                            CopyOutcome::Done
                        } else {
                            CopyOutcome::Refused
                        }));
                    })));
                },
            }
        }
    }
}

fn percent(covered: i64, total: i64) -> String {
    if total <= 0 {
        return "—".to_owned();
    }
    #[expect(clippy::cast_precision_loss)]
    let share = covered as f64 * 100.0 / total as f64;
    format!("{share:.1} %")
}

/// The latest coverage and test report, and every SARIF import — read-only: the uploads come from CI with a
/// declared source's key, never from here. Pure: the three reads are the caller's. Three figures first, the two
/// reports side by side, then the SARIF imports as a table.
#[component]
pub fn ImportsView(
    lang: Lang,
    coverage: Vec<CoverageImportView>,
    tests: Vec<TestReportImportView>,
    sarif: Vec<SarifImportView>,
) -> Element {
    let l = lang;
    let dash = || "—".to_owned();
    let packages = |state: Option<&str>| match state {
        None => ProjectWords::PackagesUnrecorded.get(l).to_owned(),
        Some("kept") => ProjectWords::PackagesKept.get(l).to_owned(),
        Some("too_many") => ProjectWords::PackagesTooMany.get(l).to_owned(),
        Some("path_refused") => ProjectWords::PackagesPathRefused.get(l).to_owned(),
        Some("inconsistent") => ProjectWords::PackagesInconsistent.get(l).to_owned(),
        Some(other) => other.to_owned(),
    };
    let latest_coverage = coverage.first().cloned();
    let latest_tests = tests.first().cloned();
    let failing = latest_tests
        .as_ref()
        .is_some_and(|t| t.failures_count > 0 || t.errors_count > 0);
    rsx! {
        div { class: "kpis imports-kpis",
            div { class: "card kpi",
                span { class: "kpi-label", {ProjectWords::KpiCoverage.get(l)} }
                span { class: "kpi-value",
                    {latest_coverage.as_ref().map_or_else(dash, |c| percent(c.lines_covered, c.lines_total))} }
            }
            div { class: "card kpi",
                span { class: "kpi-label", {ProjectWords::Tests.get(l)} }
                span { class: if failing { "kpi-value danger-ink" } else { "kpi-value" },
                    {latest_tests.as_ref().map_or_else(dash, |t| t.tests_count.to_string())} }
                if let Some(t) = &latest_tests {
                    span { class: "kpi-note", {fill(ProjectWords::KpiTestsNote.get(l), &[
                        ("failures", &t.failures_count.to_string()),
                        ("errors", &t.errors_count.to_string()),
                    ])} }
                }
            }
            div { class: "card kpi",
                span { class: "kpi-label", {ProjectWords::SarifImportsTitle.get(l)} }
                span { class: "kpi-value", "{sarif.len()}" }
            }
        }
        div { class: "imports-reports",
            section { class: "card",
                h2 { {ProjectWords::CoverageTitle.get(l)} }
                match latest_coverage {
                    None => rsx! { p { class: "muted", {ProjectWords::NoCoverage.get(l)} } },
                    Some(c) => rsx! {
                        dl { class: "provenance",
                            dt { {ProjectWords::Lines.get(l)} }
                            dd { {fill(ProjectWords::Ratio.get(l), &[("percent", &percent(c.lines_covered, c.lines_total)), ("covered", &c.lines_covered.to_string()), ("total", &c.lines_total.to_string())])} }
                            dt { {ProjectWords::Branches.get(l)} }
                            dd { {match (c.branches_covered, c.branches_total) {
                                (Some(covered), Some(total)) => fill(ProjectWords::Ratio.get(l), &[("percent", &percent(covered, total)), ("covered", &covered.to_string()), ("total", &total.to_string())]),
                                _ => ProjectWords::NoBranches.get(l).to_owned(),
                            }} }
                            dt { {ProjectWords::Packages.get(l)} } dd { {packages(c.packages_state.as_deref())} }
                            dt { {ProjectWords::Format.get(l)} } dd { "{c.format}" {c.tool_version.as_ref().map(|v| format!(" {v}")).unwrap_or_default()} }
                            dt { {ProjectWords::Commit.get(l)} } dd { code { {c.commit.clone().unwrap_or_else(dash)} } }
                            dt { {ProjectWords::Branch.get(l)} } dd { {c.branch.clone().unwrap_or_else(dash)} }
                            dt { {ProjectWords::ImportedAt.get(l)} } dd { {super::words::minute(c.imported_at)} }
                            dt { {ProjectWords::Source.get(l)} } dd { "{c.source_slug}" }
                        }
                        p { class: "hint", {ProjectWords::Stated.get(l)} }
                    },
                }
            }
            section { class: "card",
                h2 { {ProjectWords::TestsTitle.get(l)} }
                match latest_tests {
                    None => rsx! { p { class: "muted", {ProjectWords::NoTests.get(l)} } },
                    Some(t) => rsx! {
                        dl { class: "provenance",
                            dt { {ProjectWords::Tests.get(l)} } dd { "{t.tests_count}" }
                            dt { {ProjectWords::Failures.get(l)} } dd { "{t.failures_count}" }
                            dt { {ProjectWords::Errors.get(l)} } dd { "{t.errors_count}" }
                            dt { {ProjectWords::Skipped.get(l)} } dd { "{t.skipped_count}" }
                            dt { {ProjectWords::Format.get(l)} } dd { "{t.format}" }
                            dt { {ProjectWords::Commit.get(l)} } dd { code { {t.commit.clone().unwrap_or_else(dash)} } }
                            dt { {ProjectWords::Branch.get(l)} } dd { {t.branch.clone().unwrap_or_else(dash)} }
                            dt { {ProjectWords::ImportedAt.get(l)} } dd { {super::words::minute(t.imported_at)} }
                            dt { {ProjectWords::Source.get(l)} } dd { "{t.source_slug}" }
                        }
                        p { class: "hint", {ProjectWords::Stated.get(l)} }
                    },
                }
            }
        }
        h2 { {ProjectWords::SarifImportsTitle.get(l)} }
        p { class: "muted", {ProjectWords::SarifExplain.get(l)} }
        if sarif.is_empty() {
            p { class: "muted", {ProjectWords::SarifNone.get(l)} }
        } else {
            div { class: "table-scroll card flush",
                table { class: "sarif-imports",
                    thead { tr {
                        th { {ProjectWords::ColWhen.get(l)} } th { {ProjectWords::ColSource.get(l)} } th { {ProjectWords::ColTools.get(l)} }
                        th { class: "num", {ProjectWords::ColResults.get(l)} } th { class: "num", {ProjectWords::ColCreated.get(l)} }
                        th { class: "num", {ProjectWords::ColResolved.get(l)} } th { class: "num", {ProjectWords::ColReopened.get(l)} }
                        th { {ProjectWords::ColDocumentSha.get(l)} }
                    } }
                    tbody {
                        for row in sarif.iter() {
                            tr { key: "{row.id}",
                                td { {super::words::minute(row.imported_at)} br {} small { class: "muted", "{row.imported_by}" } }
                                td { "{row.source_slug}" }
                                td { for tool in row.tools.iter() { code { key: "{tool}", "{tool}" } " " } }
                                td { class: "num", "{row.results_count}" }
                                td { class: "num", "{row.created_count}" }
                                td { class: "num", "{row.resolved_count}" }
                                td { class: "num", "{row.reopened_count}" }
                                // Sixty-four characters widened the table past the page: twelve say which, the
                                // title holds the rest for whoever compares it.
                                td { code { title: "{row.document_sha256}", {row.document_sha256.chars().take(12).collect::<String>()} } }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// `/repositories/:id/imports`: what the repository's pipeline deposited — a page, for the same reasons as the
/// pipeline's.
#[component]
pub fn RepositoryImportsPage(id: i64) -> Element {
    let l = crate::app::use_lang()();
    let name = use_repository_name(id);
    let coverage = use_api(move |api, token| async move { api.coverage_imports(&token, id).await });
    let tests = use_api(move |api, token| async move { api.test_report_imports(&token, id).await });
    let sarif = use_api(move |api, token| async move { api.sarif_imports(&token, id).await });
    // A 404 is the repository's absence for this reader — the same words for hidden and gone.
    let not_visible = |failure: &crate::api::ApiFailure| {
        (failure.status == 404)
            .then(|| rsx! { p { class: "muted", {ProjectWords::NotVisible.get(l)} } })
    };
    rsx! {
        section { class: "repository-imports",
            RepositoryPageHead { lang: l, title: ProjectWords::ImportsBtn.get(l).to_owned(), name: name(),
                subtitle: ProjectWords::ReportImportsExplain.get(l).to_owned() }
            {Loaded::of(l, coverage).lead(ProjectWords::ImportsErrorLoad.get(l)).refusal(not_visible).show(|coverage| rsx! {
                {Loaded::of(l, tests).lead(ProjectWords::ImportsErrorLoad.get(l)).show(|tests| rsx! {
                    {Loaded::of(l, sarif).lead(ProjectWords::SarifErrorLoad.get(l)).show(|sarif| rsx! {
                        ImportsView { lang: l, coverage: coverage.clone(), tests: tests.clone(), sarif: sarif.clone() }
                    })}
                })}
            })}
        }
    }
}

/// The badge's state and its gestures — a pure component; publishing and revoking are the caller's.
#[component]
pub fn BadgeView(
    lang: Lang,
    state: BadgeState,
    may_change: bool,
    busy: bool,
    copied: Option<CopyOutcome>,
    on_publish: EventHandler<()>,
    on_revoke: EventHandler<()>,
    on_copy: EventHandler<String>,
) -> Element {
    let l = lang;
    let origin = crate::api::origin();
    let (status_class, status_said) = match copied {
        Some(CopyOutcome::Done) => ("ok", ProjectWords::BadgeCopied.get(l)),
        Some(CopyOutcome::Refused) => ("warning", ProjectWords::BadgeCopyRefused.get(l)),
        None => ("", ""),
    };
    rsx! {
        match (state.published, state.url.clone()) {
            (true, Some(url)) => {
                let markdown = badge_markdown(&origin, &url);
                rsx! {
                    p { img { src: "{url}", alt: ProjectWords::BadgeAlt.get(l), class: "badge-preview" } }
                    p { code { class: "path", "{origin}{url}" } }
                    div { class: "actions",
                        button { r#type: "button", onclick: move |_| on_copy.call(markdown.clone()),
                            {if copied == Some(CopyOutcome::Done) { ProjectWords::BadgeCopied } else { ProjectWords::BadgeCopy }.get(l)}
                        }
                        span { class: "{status_class}", role: "status", aria_live: "polite", "{status_said}" }
                        if may_change {
                            button { r#type: "button", disabled: busy, onclick: move |_| on_revoke.call(()), {ProjectWords::BadgeRevoke.get(l)} }
                        }
                    }
                }
            }
            _ => rsx! {
                p { class: "muted", {ProjectWords::BadgeNotPublished.get(l)} }
                if may_change {
                    button { r#type: "button", disabled: busy, onclick: move |_| on_publish.call(()), {ProjectWords::BadgePublish.get(l)} }
                }
            },
        }
    }
}

/// A repository's README badge.
#[component]
pub fn BadgePanel(
    lang: Lang,
    repository: i64,
    name: String,
    on_close: EventHandler<()>,
) -> Element {
    let l = lang;
    let session = use_session();
    let api = use_context::<Api>();
    let token = move || Bearer::of(&session());
    let may_change = session().is_some_and(|s| s.can_triage());
    let mut badge =
        use_api(move |api, token| async move { api.repository_badge(&token, repository).await });
    let mut busy = use_signal(|| false);
    let mut copied = use_signal(|| None::<CopyOutcome>);
    let mut copy_task = use_signal(|| None::<dioxus::core::Task>);
    let mut error = use_signal(|| None::<String>);
    let change = move |publish: bool| {
        let api = api.clone();
        if let Some(previous) = copy_task.write().take() {
            previous.cancel();
        }
        busy.set(true);
        error.set(None);
        spawn(async move {
            let outcome = if publish {
                api.publish_badge(&token(), repository).await
            } else {
                api.revoke_badge(&token(), repository).await
            };
            if let Err(failure) = outcome {
                let what = if publish {
                    ProjectWords::BadgePublishFailed
                } else {
                    ProjectWords::BadgeRevokeFailed
                };
                error.set(Some(format!(
                    "{} {}",
                    what.get(l),
                    failure_text(l, &failure)
                )));
            }
            copied.set(None);
            badge.restart();
            busy.set(false);
        });
    };
    let title = fill(ProjectWords::BadgeTitleOf.get(l), &[("name", &name)]);
    rsx! {
        super::Dialog { label: title.clone(), on_cancel: on_close,
            h2 { "{title}" }
            if let Some(message) = error() { p { class: "error", role: "alert", "{message}" } }
            {Loaded::of(l, badge).show(|state| rsx! {
                BadgeView { lang: l, state: state.clone(), may_change, busy: busy(), copied: copied(),
                    on_publish: { let mut change = change.clone(); move |()| change(true) },
                    on_revoke: { let mut change = change.clone(); move |()| change(false) },
                    on_copy: move |text: String| {
                        if let Some(previous) = copy_task.write().take() {
                            previous.cancel();
                        }
                        #[cfg(target_arch = "wasm32")]
                        let had_message = copied.peek().is_some();
                        copied.set(None);
                        copy_task.set(Some(spawn(async move {
                            let ok = copy(text).await;
                            #[cfg(target_arch = "wasm32")]
                            if had_message {
                                crate::timer::sleep(50).await;
                            }
                            copied.set(Some(if ok {
                                CopyOutcome::Done
                            } else {
                                CopyOutcome::Refused
                            }));
                        })));
                    },
                }
            })}
            div { class: "actions",
                button { r#type: "button", class: "link", onclick: move |_| on_close.call(()), {ProjectWords::Close.get(l)} }
            }
        }
    }
}

/// What "scan every repository" did, repository by repository: a refusal of one does not hide the others'
/// queueing, as one `forkJoin` failure did in Angular.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanAll {
    pub queued: Vec<String>,
    /// The repository and why it was refused, in the reader's words.
    pub refused: Vec<(String, String)>,
}

impl ScanAll {
    /// The sentence that sums it up.
    #[must_use]
    pub fn summary(&self, lang: Lang) -> String {
        let count = self.queued.len().to_string();
        let queued = fill(
            if self.queued.len() == 1 {
                ProjectWords::ScanAllQueuedOne
            } else {
                ProjectWords::ScanAllQueuedOther
            }
            .get(lang),
            &[("count", &count)],
        );
        if self.refused.is_empty() {
            queued
        } else {
            format!(
                "{queued} {}",
                fill(
                    ProjectWords::ScanAllRefused.get(lang),
                    &[("count", &self.refused.len().to_string())]
                )
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ci/check-cli-pin.sh` holds Angular's pin; this holds the Rust interface's to the same script.
    #[test]
    fn the_snippets_pin_the_cli_beside_them() {
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../scripts/vectispire-cli.sh");
        let bytes = std::fs::read(&script).expect("scripts/vectispire-cli.sh");
        let output = std::process::Command::new("shasum")
            .args(["-a", "256"])
            .arg(&script)
            .output()
            .or_else(|_| {
                std::process::Command::new("sha256sum")
                    .arg(&script)
                    .output()
            })
            .expect("a SHA-256 tool");
        let actual = String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_owned();
        assert!(!bytes.is_empty());
        assert_eq!(
            actual, CLI_SCRIPT_SHA256,
            "set CLI_SCRIPT_SHA256 to the digest of scripts/vectispire-cli.sh"
        );
    }

    #[test]
    fn every_snippet_checks_the_digest_before_running_and_names_the_repository() {
        for platform in CiPlatform::ALL {
            let snippet = ci_snippet(platform, "https://vectispire.example", 42);
            let check = snippet
                .find(&format!(
                    "echo \"{CLI_SCRIPT_SHA256}  vectispire-cli.sh\" | sha256sum -c -"
                ))
                .unwrap_or_else(|| panic!("{platform:?} runs an unchecked CLI"));
            let run = snippet.find("./vectispire-cli.sh").expect("runs the CLI");
            assert!(check < run, "{platform:?} runs the CLI before checking it");
            assert!(snippet.contains("--repo-id 42"), "{platform:?}");
            assert!(snippet.contains(&cli_script_url()), "{platform:?}");
            // `| sha256sum` is the check itself; a shell at the end of a pipe is what must never appear.
            let piped = snippet.lines().any(|line| {
                let line = line.trim_end();
                line.ends_with("| sh") || line.ends_with("| bash")
            });
            assert!(!piped, "{platform:?} pipes into a shell");
        }
        assert!(
            ci_snippet(CiPlatform::GitHub, "o", 1).contains("${{ secrets.VECTISPIRE_API_KEY }}")
        );
        assert!(
            ci_snippet(CiPlatform::Jenkins, "o", 1).starts_with("// Jenkinsfile\npipeline {\n")
        );
        assert!(ci_snippet(CiPlatform::Cli, "o", 1).contains(&cli_signer()));
        assert!(cli_script_url().contains(&format!("/v{RELEASE}/")));
    }

    #[test]
    fn the_badge_markdown_links_the_image_to_the_screen() {
        assert_eq!(
            badge_markdown("https://v.example", "/api/v1/scorecards/badges/t.svg"),
            "[![Vectispire Security](https://v.example/api/v1/scorecards/badges/t.svg)](https://v.example/repositories)"
        );
    }

    #[test]
    fn a_scan_of_everything_says_what_was_queued_and_what_was_refused() {
        let mut all = ScanAll {
            queued: vec!["a".into()],
            refused: Vec::new(),
        };
        assert_eq!(
            all.summary(Lang::En),
            "Scan queued for 1 repository. The workers will start the scan."
        );
        all.queued.push("b".into());
        all.refused.push(("c".into(), "no".into()));
        assert_eq!(
            all.summary(Lang::Fr),
            "Analyse planifiée pour 2 dépôts. Les workers vont démarrer les analyses. 1 dépôt(s) refusé(s), détaillé(s) ci-dessous."
        );
    }
}
