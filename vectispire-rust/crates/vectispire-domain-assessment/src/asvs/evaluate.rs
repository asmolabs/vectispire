//! Deterministic OWASP ASVS 5.0 evaluator for one project — pure, no I/O, no LLM.
//!
//! Combines:
//! 1. Open unsettled findings (`asvs_refs` + curated `CWE -> ASVS 5.0` + built-in Secret/SCA signals);
//! 2. ASVS-tagged JUnit test suites (`V8.2.1` or `V8_2_1` in suite name);
//! 3. Conservative multi-repository stack applicability (SBOM PURLs + census languages + excerpts);
//! 4. Deterministic code pointers (`asvs_excerpts` + unauthenticated `api_discovery` endpoints);
//! 5. Human decisions (`t_project_asvs_entry`) and divergence detection.

use super::catalogue::{self, CatalogueLang, Requirement, STANDARD_VERSION};
use super::mapping::{match_finding, ruleset_version};
use crate::asvs_excerpts::AsvsExcerpts;
use crate::issue::{FindingType, Severity};
use crate::owasp_tag::extract_asvs_refs;
use crate::rules::Language;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;
use vectispire_contracts::asvs::{
    AsvsChapterSummary, AsvsCodePointer, AsvsDecision, AsvsDecisionStatus, AsvsDivergence,
    AsvsEntryRequest, AsvsFindingRef, AsvsLevel, AsvsMeasuredStatus, AsvsProjectOverview,
    AsvsProjectView, AsvsRequirementView, AsvsSuggestion, AsvsSuggestionKind, AsvsSummaryCounts,
    AsvsTestRef,
};
use vectispire_kernel::instant::Instant;
use vectispire_kernel::lenient::Lenient;

/// Maximum characters accepted for a decision's comment.
pub const MAX_COMMENT: usize = 4_000;
/// Maximum characters accepted for a decision's evidence URL.
pub const MAX_EVIDENCE_URL: usize = 2_000;
/// Maximum code pointers attached to one chapter in the API response.
const MAX_CHAPTER_POINTERS: usize = 8;
/// Maximum findings attached to one requirement in the API response.
const MAX_FINDINGS_PER_REQ: usize = 25;

static UNDERSCORE_ASVS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^A-Za-z0-9])(?i-u:v)([1-9][0-9]?)_([0-9]+)_([0-9]+)(?:$|[^0-9])").ok()
});

/// Input validation errors when saving a human decision on an ASVS requirement.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AsvsError {
    #[error("Unknown OWASP ASVS 5.0.0 requirement identifier: {0}")]
    UnknownRequirement(String),
    #[error("A justification comment is required when marking a requirement as not applicable.")]
    JustificationRequired,
    #[error("Comment must be at most {MAX_COMMENT} characters.")]
    CommentTooLong,
    #[error(
        "Evidence URL must be an http:// or https:// address with a host, at most {MAX_EVIDENCE_URL} characters."
    )]
    InvalidEvidenceUrl,
}

/// Validated human decision ready to persist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEntry {
    pub req_id: String,
    pub status: AsvsDecisionStatus,
    pub comment: Option<String>,
    pub evidence_url: Option<String>,
}

impl ValidatedEntry {
    /// Parses and validates a decision payload at the API edge.
    ///
    /// # Errors
    /// Returns [`AsvsError`] if `req_id` is not in ASVS 5.0.0, if `NotApplicable` carries no
    /// justification, or if the comment or URL fails its bounds.
    pub fn parse(req_id: &str, request: &AsvsEntryRequest) -> Result<Self, AsvsError> {
        let req_id = req_id.trim();
        if !catalogue::is_valid_req_id(req_id) {
            return Err(AsvsError::UnknownRequirement(req_id.to_owned()));
        }

        let comment = request
            .comment
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(text) = &comment
            && text.chars().count() > MAX_COMMENT
        {
            return Err(AsvsError::CommentTooLong);
        }
        if request.status == AsvsDecisionStatus::NotApplicable && comment.is_none() {
            return Err(AsvsError::JustificationRequired);
        }

        let evidence_url = match request
            .evidence_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => None,
            Some(url) => {
                if !is_valid_http_url(url) {
                    return Err(AsvsError::InvalidEvidenceUrl);
                }
                Some(url.to_owned())
            }
        };

        Ok(Self {
            req_id: req_id.to_owned(),
            status: request.status,
            comment,
            evidence_url,
        })
    }
}

fn is_valid_http_url(raw: &str) -> bool {
    if raw.len() > MAX_EVIDENCE_URL || raw.chars().any(char::is_whitespace) {
        return false;
    }
    let rest = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"));
    let Some(rest) = rest else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.split('@').next_back().unwrap_or("");
    let host = host.split(':').next().unwrap_or("");
    !host.is_empty() && !host.starts_with('.') && !host.ends_with('.')
}

/// One repository's deterministic signals for a project.
#[derive(Debug, Clone, Default)]
pub struct RepositoryFacts {
    pub id: i64,
    pub name: String,
    pub has_sbom: bool,
    pub purls: BTreeSet<String>,
    pub languages: BTreeSet<Language>,
    pub unauthenticated_endpoints: Vec<EndpointFact>,
    pub excerpts: Option<AsvsExcerpts>,
}

/// An unauthenticated HTTP endpoint discovered by static API discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointFact {
    pub method: String,
    pub path: String,
    pub file_path: Option<String>,
    pub line: Option<i32>,
}

/// One open, unsettled issue on a repository of the project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueFact {
    pub issue_id: i64,
    pub repository_id: i64,
    pub kind: FindingType,
    pub severity: Severity,
    pub kev: bool,
    pub identifier: Option<String>,
    pub file_path: Option<String>,
    pub line: Option<i32>,
    pub tool: String,
    pub cwes: Option<String>,
    pub asvs_refs: Option<String>,
}

/// One JUnit test suite from the newest test report import of a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestSuiteFact {
    pub repository_id: i64,
    pub suite_name: String,
    pub tests: i32,
    pub failures: i32,
    pub errors: i32,
    pub skipped: i32,
}

/// Stored human decision row from `t_project_asvs_entry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDecision {
    pub req_id: String,
    pub status: Lenient<AsvsDecisionStatus>,
    pub comment: Option<String>,
    pub evidence_url: Option<String>,
    pub decided_by: String,
    pub decided_at: Instant,
}

/// All deterministic facts + human decisions for one project.
#[derive(Debug, Clone, Default)]
pub struct ProjectFacts {
    pub project_id: i64,
    pub project_name: String,
    pub solution_name: Option<String>,
    pub repositories: Vec<RepositoryFacts>,
    pub open_issues: Vec<IssueFact>,
    pub test_suites: Vec<TestSuiteFact>,
    pub decisions: Vec<StoredDecision>,
}

/// Evaluates a project's OWASP ASVS 5.0 posture at `target_level` in `lang`, at `now`.
#[must_use]
pub fn evaluate_project(
    facts: &ProjectFacts,
    target_level: AsvsLevel,
    lang: CatalogueLang,
    now: Instant,
) -> AsvsProjectView {
    let repo_names: BTreeMap<i64, &str> = facts
        .repositories
        .iter()
        .map(|r| (r.id, r.name.as_str()))
        .collect();

    // 1. Index open findings by ASVS requirement ID.
    let mut findings_by_req: BTreeMap<String, Vec<AsvsFindingRef>> = BTreeMap::new();
    for issue in &facts.open_issues {
        let matches = match_finding(
            issue.kind,
            issue.severity,
            issue.kev,
            issue.cwes.as_deref(),
            issue.asvs_refs.as_deref(),
        );
        let repo_name = repo_names
            .get(&issue.repository_id)
            .copied()
            .unwrap_or("repository")
            .to_owned();
        for (req_id, matched_by) in matches {
            let bucket = findings_by_req.entry(req_id).or_default();
            if bucket.len() < MAX_FINDINGS_PER_REQ {
                bucket.push(AsvsFindingRef {
                    issue_id: issue.issue_id,
                    repository_id: issue.repository_id,
                    repository: repo_name.clone(),
                    severity: issue.severity.wire_name().to_owned(),
                    identifier: issue.identifier.clone(),
                    file_path: issue.file_path.clone(),
                    line: issue.line,
                    tool: issue.tool.clone(),
                    matched_by,
                });
            }
        }
    }

    // 2. Index ASVS-tagged JUnit suites by requirement ID.
    let mut tests_by_req: BTreeMap<String, Vec<AsvsTestRef>> = BTreeMap::new();
    for suite in &facts.test_suites {
        let reqs = suite_asvs_ids(&suite.suite_name);
        if reqs.is_empty() {
            continue;
        }
        let repo_name = repo_names
            .get(&suite.repository_id)
            .copied()
            .unwrap_or("repository")
            .to_owned();
        for req_id in reqs {
            tests_by_req.entry(req_id).or_default().push(AsvsTestRef {
                repository_id: suite.repository_id,
                repository: repo_name.clone(),
                suite_name: suite.suite_name.clone(),
                tests: suite.tests,
                failures: suite.failures,
                errors: suite.errors,
                skipped: suite.skipped,
            });
        }
    }

    // 3. Index stored human decisions by requirement ID.
    let decisions_by_req: BTreeMap<&str, &StoredDecision> = facts
        .decisions
        .iter()
        .map(|d| (d.req_id.as_str(), d))
        .collect();

    // 4. Compute multi-repository inventory completeness and applicability profile.
    let repository_count = i32::try_from(facts.repositories.len()).unwrap_or(i32::MAX);
    let inventoried_repositories = i32::try_from(
        facts
            .repositories
            .iter()
            .filter(|r| r.has_sbom && !r.languages.is_empty())
            .count(),
    )
    .unwrap_or(i32::MAX);
    let stack = StackProfile::of(&facts.repositories);
    let pointers_by_chapter = build_chapter_pointers(&facts.repositories);

    // 5. Evaluate every requirement in the target level.
    let mut requirements = Vec::new();
    let mut chapter_order: Vec<String> = Vec::new();
    let mut chapter_builders: BTreeMap<String, AsvsChapterSummary> = BTreeMap::new();
    let mut summary = AsvsSummaryCounts::default();

    for req in catalogue::for_level(lang, target_level) {
        let findings = findings_by_req.remove(&req.req_id).unwrap_or_default();
        let tests = tests_by_req.remove(&req.req_id).unwrap_or_default();
        let decision = decisions_by_req
            .get(req.req_id.as_str())
            .map(|d| AsvsDecision {
                status: d.status.clone(),
                comment: d.comment.clone(),
                evidence_url: d.evidence_url.clone(),
                decided_by: d.decided_by.clone(),
                decided_at: d.decided_at,
            });

        let measured = measure(&findings, &tests);
        let chapter_has_pointers = pointers_by_chapter
            .get(&req.chapter_id)
            .is_some_and(|p| !p.is_empty());
        let suggestion = suggest(req, &findings, &tests, &stack, chapter_has_pointers, lang);
        let divergence = divergence_of(decision.as_ref(), measured);

        summary.total += 1;
        if !findings.is_empty() {
            summary.with_findings += 1;
        }
        if measured == AsvsMeasuredStatus::PassByTests {
            summary.passed_by_tests += 1;
        }
        if divergence == AsvsDivergence::Contradicted {
            summary.contradicted += 1;
        }
        if suggestion.is_some() {
            summary.suggested += 1;
        }

        let chapter = chapter_builders
            .entry(req.chapter_id.clone())
            .or_insert_with(|| {
                chapter_order.push(req.chapter_id.clone());
                AsvsChapterSummary {
                    chapter_id: req.chapter_id.clone(),
                    chapter_name: req.chapter_name.clone(),
                    total: 0,
                    compliant: 0,
                    partially_compliant: 0,
                    non_compliant: 0,
                    not_applicable: 0,
                    not_assessed: 0,
                    with_findings: 0,
                    contradicted: 0,
                    suggested: 0,
                    pointers: pointers_by_chapter
                        .get(&req.chapter_id)
                        .cloned()
                        .unwrap_or_default(),
                }
            });
        chapter.total += 1;
        if !findings.is_empty() {
            chapter.with_findings += 1;
        }
        if divergence == AsvsDivergence::Contradicted {
            chapter.contradicted += 1;
        }
        if suggestion.is_some() {
            chapter.suggested += 1;
        }

        match decision.as_ref().and_then(|d| d.status.known()) {
            Some(AsvsDecisionStatus::Compliant) => {
                summary.assessed += 1;
                summary.compliant += 1;
                chapter.compliant += 1;
            }
            Some(AsvsDecisionStatus::PartiallyCompliant) => {
                summary.assessed += 1;
                summary.partially_compliant += 1;
                chapter.partially_compliant += 1;
            }
            Some(AsvsDecisionStatus::NonCompliant) => {
                summary.assessed += 1;
                summary.non_compliant += 1;
                chapter.non_compliant += 1;
            }
            Some(AsvsDecisionStatus::NotApplicable) => {
                summary.assessed += 1;
                summary.not_applicable += 1;
                chapter.not_applicable += 1;
            }
            Some(AsvsDecisionStatus::NotAssessed) | None => {
                summary.not_assessed += 1;
                chapter.not_assessed += 1;
            }
        }

        requirements.push(AsvsRequirementView {
            req_id: req.req_id.clone(),
            chapter_id: req.chapter_id.clone(),
            chapter_name: req.chapter_name.clone(),
            section_id: req.section_id.clone(),
            section_name: req.section_name.clone(),
            level: req.level,
            description: req.description.clone(),
            measured,
            divergence,
            decision,
            suggestion,
            findings,
            tests,
        });
    }

    let chapters = chapter_order
        .into_iter()
        .filter_map(|id| chapter_builders.remove(&id))
        .collect();

    AsvsProjectView {
        project_id: facts.project_id,
        project_name: facts.project_name.clone(),
        standard_version: STANDARD_VERSION.to_owned(),
        language: lang.code().to_owned(),
        target_level,
        ruleset_version: ruleset_version().to_owned(),
        repository_count,
        inventoried_repositories,
        computed_at: now,
        summary,
        chapters,
        requirements,
    }
}

/// Builds a compact overview row for `GET /api/v1/asvs`.
#[must_use]
pub fn overview_of(
    facts: &ProjectFacts,
    target_level: AsvsLevel,
    lang: CatalogueLang,
    now: Instant,
) -> AsvsProjectOverview {
    let view = evaluate_project(facts, target_level, lang, now);
    AsvsProjectOverview {
        project_id: view.project_id,
        project_name: view.project_name,
        solution_name: facts.solution_name.clone(),
        repository_count: view.repository_count,
        target_level: view.target_level,
        summary: view.summary,
    }
}

/// Extracts valid ASVS 5.0 requirement IDs from a JUnit suite name (`V8.2.1` or `V8_2_1`).
#[must_use]
pub fn suite_asvs_ids(suite_name: &str) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for id in extract_asvs_refs(suite_name) {
        if catalogue::is_valid_req_id(&id) {
            ids.insert(id);
        }
    }
    if let Some(regex) = UNDERSCORE_ASVS.as_ref() {
        for cap in regex.captures_iter(suite_name) {
            if let (Some(c), Some(s), Some(r)) = (cap.get(1), cap.get(2), cap.get(3)) {
                let candidate = format!("V{}.{}.{}", c.as_str(), s.as_str(), r.as_str());
                if catalogue::is_valid_req_id(&candidate) {
                    ids.insert(candidate);
                }
            }
        }
    }
    ids
}

fn measure(findings: &[AsvsFindingRef], tests: &[AsvsTestRef]) -> AsvsMeasuredStatus {
    // Open contradicting findings always dominate.
    if !findings.is_empty() {
        return AsvsMeasuredStatus::FailByFindings;
    }
    let any_failed = tests.iter().any(|t| t.failures > 0 || t.errors > 0);
    if any_failed {
        return AsvsMeasuredStatus::FailByTests;
    }
    let executed: i32 = tests.iter().map(|t| (t.tests - t.skipped).max(0)).sum();
    if executed > 0 {
        return AsvsMeasuredStatus::PassByTests;
    }
    AsvsMeasuredStatus::NotMeasured
}

fn suggest(
    req: &Requirement,
    findings: &[AsvsFindingRef],
    tests: &[AsvsTestRef],
    stack: &StackProfile,
    chapter_has_pointers: bool,
    lang: CatalogueLang,
) -> Option<AsvsSuggestion> {
    // 1. Open findings -> supported NO.
    if !findings.is_empty() {
        let count = findings.len();
        let first = &findings[0];
        let location = first
            .file_path
            .as_deref()
            .map(|p| match first.line {
                Some(line) if line > 0 => format!("{p}:{line}"),
                _ => p.to_owned(),
            })
            .unwrap_or_else(|| first.repository.clone());
        let rationale = match lang {
            CatalogueLang::Fr => format!(
                "{count} constat(s) ouvert(s) relié(s) via {} (ex. {} sur {location}).",
                first.matched_by, first.tool
            ),
            CatalogueLang::En => format!(
                "{count} open finding(s) matched via {} (e.g. {} at {location}).",
                first.matched_by, first.tool
            ),
        };
        return Some(AsvsSuggestion {
            kind: AsvsSuggestionKind::No,
            supported: true,
            rationale,
        });
    }

    // 2. Failing ASVS-tagged JUnit suite -> supported NO.
    if let Some(failed) = tests.iter().find(|t| t.failures > 0 || t.errors > 0) {
        let rationale = match lang {
            CatalogueLang::Fr => format!(
                "Suite de tests « {} » en échec ({} échec(s), {} erreur(s)) sur {}.",
                failed.suite_name, failed.failures, failed.errors, failed.repository
            ),
            CatalogueLang::En => format!(
                "Test suite `{}` failed ({} failure(s), {} error(s)) on {}.",
                failed.suite_name, failed.failures, failed.errors, failed.repository
            ),
        };
        return Some(AsvsSuggestion {
            kind: AsvsSuggestionKind::No,
            supported: true,
            rationale,
        });
    }

    // 3. Passing ASVS-tagged JUnit suite(s) -> supported YES.
    let executed: i32 = tests.iter().map(|t| (t.tests - t.skipped).max(0)).sum();
    if executed > 0 {
        let suites = tests.len();
        let rationale = match lang {
            CatalogueLang::Fr => format!(
                "{suites} suite(s) de tests taguée(s) {} réussie(s) ({executed} test(s) exécuté(s), 0 échec).",
                req.req_id
            ),
            CatalogueLang::En => format!(
                "{suites} test suite(s) tagged {} passed ({executed} executed test(s), 0 failures).",
                req.req_id
            ),
        };
        return Some(AsvsSuggestion {
            kind: AsvsSuggestionKind::Yes,
            supported: true,
            rationale,
        });
    }

    // 4. Conservative stack applicability -> unsupported NOT_APPLICABLE (human must confirm).
    if let Some(reason) = stack.not_applicable_reason(req, lang) {
        return Some(AsvsSuggestion {
            kind: AsvsSuggestionKind::NotApplicable,
            supported: false,
            rationale: reason,
        });
    }

    // 5. Code pointers exist for this chapter -> unsupported REVIEW_CODE hint.
    if chapter_has_pointers {
        let rationale = match lang {
            CatalogueLang::Fr => format!(
                "Des extraits de code ou endpoints pertinents ont été repérés pour le chapitre {}.",
                req.chapter_id
            ),
            CatalogueLang::En => format!(
                "Relevant code excerpts or endpoints were collected for chapter {}.",
                req.chapter_id
            ),
        };
        return Some(AsvsSuggestion {
            kind: AsvsSuggestionKind::ReviewCode,
            supported: false,
            rationale,
        });
    }

    None
}

fn divergence_of(decision: Option<&AsvsDecision>, measured: AsvsMeasuredStatus) -> AsvsDivergence {
    let Some(status) = decision.and_then(|d| d.status.known()) else {
        return AsvsDivergence::Unassessed;
    };
    match (status, measured) {
        (AsvsDecisionStatus::NotAssessed, _) => AsvsDivergence::Unassessed,
        (AsvsDecisionStatus::NotApplicable, _) => AsvsDivergence::NotApplicable,
        (
            AsvsDecisionStatus::Compliant,
            AsvsMeasuredStatus::FailByFindings | AsvsMeasuredStatus::FailByTests,
        ) => AsvsDivergence::Contradicted,
        (
            AsvsDecisionStatus::NonCompliant | AsvsDecisionStatus::PartiallyCompliant,
            AsvsMeasuredStatus::PassByTests,
        ) => AsvsDivergence::Understated,
        (AsvsDecisionStatus::Compliant, AsvsMeasuredStatus::PassByTests)
        | (
            AsvsDecisionStatus::NonCompliant | AsvsDecisionStatus::PartiallyCompliant,
            AsvsMeasuredStatus::FailByFindings | AsvsMeasuredStatus::FailByTests,
        ) => AsvsDivergence::Consistent,
        (_, AsvsMeasuredStatus::NotMeasured) => AsvsDivergence::NotMeasuredHere,
    }
}

/// Multi-repository technology presence, computed only when EVERY repository in the project has a
/// recorded SBOM and language census (absent is never treated as "not used").
struct StackProfile {
    complete: bool,
    repo_count: usize,
    has_webrtc: bool,
    has_oauth_oidc: bool,
    has_graphql: bool,
    has_websocket: bool,
    has_web_frontend: bool,
}

impl StackProfile {
    fn of(repositories: &[RepositoryFacts]) -> Self {
        let repo_count = repositories.len();
        let complete = repo_count > 0
            && repositories
                .iter()
                .all(|r| r.has_sbom && !r.languages.is_empty());
        if !complete {
            return Self {
                complete: false,
                repo_count,
                has_webrtc: true,
                has_oauth_oidc: true,
                has_graphql: true,
                has_websocket: true,
                has_web_frontend: true,
            };
        }

        let has_purl_matching = |needles: &[&str]| {
            repositories.iter().any(|r| {
                r.purls.iter().any(|p| {
                    let lower = p.to_ascii_lowercase();
                    needles.iter().any(|n| lower.contains(n))
                })
            })
        };
        let has_chapter_excerpts = |chapter: &str| {
            repositories.iter().any(|r| {
                r.excerpts
                    .as_ref()
                    .and_then(|e| e.chapters.iter().find(|c| c.chapter == chapter))
                    .is_some_and(|c| !c.excerpts.is_empty())
            })
        };

        let has_webrtc =
            has_purl_matching(&["webrtc", "pion", "coturn", "libwebrtc", "simple-peer"])
                || has_chapter_excerpts("V17");
        let has_oauth_oidc = has_purl_matching(&[
            "oauth",
            "oidc",
            "openid",
            "keycloak",
            "auth0",
            "passport",
            "next-auth",
            "spring-security-oauth",
        ]) || has_chapter_excerpts("V10");
        let has_graphql = has_purl_matching(&[
            "graphql",
            "apollo",
            "async-graphql",
            "juniper",
            "graphene",
            "strawberry",
            "hotchocolate",
        ]);
        let has_websocket = has_purl_matching(&[
            "websocket",
            "tungstenite",
            "socket.io",
            "signalr",
            "gorilla/websocket",
            "websockets",
        ]);
        let has_web_frontend = repositories.iter().any(|r| {
            r.languages.iter().any(|l| {
                matches!(
                    l,
                    Language::Javascript | Language::Typescript | Language::Html
                )
            })
        }) || has_purl_matching(&[
            "react",
            "angular",
            "vue",
            "svelte",
            "dioxus",
            "thymeleaf",
            "jinja",
            "handlebars",
            "razor",
            "htmx",
        ]) || has_chapter_excerpts("V3");

        Self {
            complete,
            repo_count,
            has_webrtc,
            has_oauth_oidc,
            has_graphql,
            has_websocket,
            has_web_frontend,
        }
    }

    fn not_applicable_reason(&self, req: &Requirement, lang: CatalogueLang) -> Option<String> {
        if !self.complete {
            return None;
        }
        let n = self.repo_count;
        if req.chapter_id == "V17" && !self.has_webrtc {
            return Some(match lang {
                CatalogueLang::Fr => format!(
                    "Aucune dépendance ni marqueur WebRTC détecté sur les {n}/{n} dépôts inventoriés — confirmez avant de valider."
                ),
                CatalogueLang::En => format!(
                    "No WebRTC dependency or marker detected across {n}/{n} inventoried repositories — confirm before deciding."
                ),
            });
        }
        if req.chapter_id == "V10" && !self.has_oauth_oidc {
            return Some(match lang {
                CatalogueLang::Fr => format!(
                    "Aucune dépendance ni marqueur OAuth/OIDC détecté sur les {n}/{n} dépôts inventoriés — confirmez avant de valider."
                ),
                CatalogueLang::En => format!(
                    "No OAuth/OIDC dependency or marker detected across {n}/{n} inventoried repositories — confirm before deciding."
                ),
            });
        }
        if req.section_id == "V4.3" && !self.has_graphql {
            return Some(match lang {
                CatalogueLang::Fr => format!(
                    "Aucune dépendance GraphQL détectée dans le SBOM des {n}/{n} dépôts — confirmez avant de valider."
                ),
                CatalogueLang::En => format!(
                    "No GraphQL dependency detected in the SBOM of {n}/{n} repositories — confirm before deciding."
                ),
            });
        }
        if req.section_id == "V4.4" && !self.has_websocket {
            return Some(match lang {
                CatalogueLang::Fr => format!(
                    "Aucune dépendance WebSocket détectée dans le SBOM des {n}/{n} dépôts — confirmez avant de valider."
                ),
                CatalogueLang::En => format!(
                    "No WebSocket dependency detected in the SBOM of {n}/{n} repositories — confirm before deciding."
                ),
            });
        }
        if req.chapter_id == "V3" && !self.has_web_frontend {
            return Some(match lang {
                CatalogueLang::Fr => format!(
                    "Aucun langage ou framework frontend web détecté sur les {n}/{n} dépôts — confirmez avant de valider."
                ),
                CatalogueLang::En => format!(
                    "No web frontend language or framework detected across {n}/{n} repositories — confirm before deciding."
                ),
            });
        }
        None
    }
}

fn build_chapter_pointers(
    repositories: &[RepositoryFacts],
) -> BTreeMap<String, Vec<AsvsCodePointer>> {
    let mut by_chapter: BTreeMap<String, Vec<AsvsCodePointer>> = BTreeMap::new();

    for repo in repositories {
        if let Some(excerpts) = &repo.excerpts {
            for bundle in &excerpts.chapters {
                let target = by_chapter.entry(bundle.chapter.clone()).or_default();
                for ex in &bundle.excerpts {
                    if target.len() >= MAX_CHAPTER_POINTERS {
                        break;
                    }
                    let snippet = ex.text.lines().take(6).collect::<Vec<_>>().join("\n");
                    target.push(AsvsCodePointer {
                        repository_id: repo.id,
                        repository: repo.name.clone(),
                        path: ex.path.clone(),
                        start_line: ex.start_line,
                        end_line: ex.end_line,
                        snippet,
                    });
                }
            }
        }

        // Unauthenticated API endpoints discovered statically guide V4 (API) and V8 (Authorization).
        for ep in repo.unauthenticated_endpoints.iter().take(5) {
            for chapter in ["V4", "V8"] {
                let target = by_chapter.entry(chapter.to_owned()).or_default();
                if target.len() < MAX_CHAPTER_POINTERS {
                    let line = ep.line.and_then(|l| u32::try_from(l).ok()).unwrap_or(1);
                    target.push(AsvsCodePointer {
                        repository_id: repo.id,
                        repository: repo.name.clone(),
                        path: ep.file_path.clone().unwrap_or_else(|| ep.path.clone()),
                        start_line: line,
                        end_line: line,
                        snippet: format!(
                            "Unauthenticated endpoint discovered: {} {}",
                            ep.method, ep.path
                        ),
                    });
                }
            }
        }
    }

    by_chapter
}
