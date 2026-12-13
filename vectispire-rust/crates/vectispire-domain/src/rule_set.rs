//! Uploaded Semgrep rule sets — Java's `RuleSet`, `RuleCoverage.assess`, `RuleSetLosesIssuesException`
//! and the rules of `RuleSetService` and `RuleSetAdministrationService`.
//!
//! **Vectispire never parses these rules, and that is a security decision**: the bytes are stored
//! verbatim and handed to Semgrep, which runs them in a container with the network cut. The rule
//! counting and id extraction below are bounded patterns over size-capped input, used only to tell an
//! operator what they are about to do.
//!
//! **The file names are ours** — `rule-0001.yaml`, `rule-0002.yaml`… — which removes path traversal as
//! a class: no uploaded name is ever a path. And **the content hash is a stored, agent-visible value**
//! (`t_semgrep_rule_set.content_hash`, the `rulesHash` of every task, the key of
//! `GET /api/v1/agent/rules/{hash}`): its formula is Java's, proven by the JVM (`parity/RuleSets.java`).
//!
//! **Activation is the destructive gesture**: a rule id enters an issue's fingerprint, so a rule that
//! leaves the active set takes its open issues — and their triage — with it at the next scan. The
//! impact is said before, and the change is refused unless the caller names exactly that loss.

use crate::rules::{BUNDLED, StoredFile};
use crate::target::ScanTarget;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::wire_enum;

/// `RuleSet.MAX_FILES`: above the upstream catalogue's few thousand files.
pub const MAX_FILES: usize = 8_000;
/// `RuleSet.MAX_FILE_BYTES`.
pub const MAX_FILE_BYTES: usize = 512 * 1024;
/// `RuleSet.MAX_TOTAL_BYTES`.
pub const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;
/// `RequestBodyLimits.ruleSetUpload`: the JSON escapes every quote and line break of the YAML, so a set
/// at the domain's own limit must still arrive.
pub const BODY_LIMIT: usize = 64 * 1024 * 1024;
/// The name's column.
const MAX_NAME_LENGTH: usize = 255;
/// `BoundedText.TEXT_MAX`: the activation note's column.
const MAX_NOTE_LENGTH: usize = 16_000;
/// How many rule ids a refusal's sentence names before saying how many more.
const NAMED_IN_DETAIL: usize = 10;

/// An upload as the screen sends it: JSON, never an archive — nothing to extract server-side.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct UploadRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub files: Option<Vec<UploadedFile>>,
    /// `true` keeps the rules whose `metadata.subcategory` names `audit`. Absent or `false` leaves them out,
    /// rule by rule, as the catalogue's import does (Rust's: Java keeps an upload whole).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_audit_rules: Option<bool>,
    /// `true` keeps the rules whose `metadata.confidence` is `LOW`. Absent or `false` leaves them out; a rule
    /// that declares no confidence is kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_low_confidence_rules: Option<bool>,
}

/// One uploaded file: the operator's name — recorded, displayed, never a path — and its content.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UploadedFile {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
}

/// An upload refused, in the words the operator reads (`InvalidRuleSetException`): 400.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct InvalidRuleSet(pub String);

/// An upload accepted: its name, its files under Vectispire's names, and what the screen and the
/// executors read of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedSet {
    pub name: String,
    pub files: Vec<StoredFile>,
    pub content_hash: String,
    pub rule_count: i32,
    pub file_count: i32,
    pub size_bytes: i64,
}

impl AcceptedSet {
    /// `t_semgrep_rule_set.files`: the stored files as Jackson writes the records — `path`,
    /// `originalName`, `content`, in that order — through the one Jackson writer: a rule file holding a control
    /// character is stored `\u001F`, as Java stored it, where `serde_json` wrote `\u001f`. Nothing compares the
    /// column's bytes (the content hash is the files' own); it is stored, so it is written as Java wrote it.
    ///
    /// # Errors
    /// Never in practice: the files are plain strings.
    pub fn files_json(&self) -> Result<String, serde_json::Error> {
        Ok(vectispire_kernel::jackson_json::to_jackson_string(
            &self.files,
        ))
    }
}

/// `String.trim`'s whitespace: every code unit up to U+0020.
fn java_trimmed(value: &str) -> &str {
    value.trim_matches(|c: char| c <= ' ')
}

/// `\.ya?ml$`, case aside, with `find()`: `$` also matches before one final line terminator.
fn is_yaml_name(name: &str) -> bool {
    let without_terminator = ["\r\n", "\n", "\r", "\u{85}", "\u{2028}", "\u{2029}"]
        .iter()
        .find_map(|t| name.strip_suffix(t))
        .unwrap_or(name);
    let lower = without_terminator.to_ascii_lowercase();
    lower.ends_with(".yaml") || lower.ends_with(".yml")
}

impl TryFrom<&UploadRequest> for AcceptedSet {
    type Error = InvalidRuleSet;

    /// `RuleSetService.store` then `RuleSet.accept`: the name first, then every file, refused rather
    /// than filtered — an operator who uploaded forty files and got thirty-eight would believe in
    /// coverage they do not have.
    fn try_from(request: &UploadRequest) -> Result<Self, Self::Error> {
        let name = java_trimmed(request.name.as_deref().unwrap_or_default());
        if name.is_empty() {
            return Err(InvalidRuleSet("A rule set needs a name.".to_owned()));
        }
        if name.encode_utf16().count() > MAX_NAME_LENGTH {
            return Err(InvalidRuleSet(format!(
                "A rule set's name is at most {MAX_NAME_LENGTH} characters."
            )));
        }
        let files = accept(request.files.as_deref().unwrap_or_default())?;
        let ids = rule_ids_of(&files);
        let size_bytes = files
            .iter()
            .map(|f| f.content.as_deref().map_or(0, str::len))
            .sum::<usize>();
        Ok(Self {
            name: name.to_owned(),
            content_hash: content_hash(&files),
            rule_count: i32::try_from(ids.len()).unwrap_or(i32::MAX),
            file_count: i32::try_from(files.len()).unwrap_or(i32::MAX),
            size_bytes: i64::try_from(size_bytes).unwrap_or(i64::MAX),
            files,
        })
    }
}

/// `RuleSet.accept`: each file a non-empty YAML of bounded size, renamed `rule-NNNN.yaml` in upload
/// order.
///
/// # Errors
/// The first file refused, in Java's words.
pub fn accept(files: &[UploadedFile]) -> Result<Vec<StoredFile>, InvalidRuleSet> {
    if files.is_empty() {
        return Err(InvalidRuleSet("No file was uploaded.".to_owned()));
    }
    if files.len() > MAX_FILES {
        return Err(InvalidRuleSet(format!(
            "Too many files: {}, the limit is {MAX_FILES}.",
            files.len()
        )));
    }
    let mut total = 0_usize;
    files
        .iter()
        .enumerate()
        .map(|(index, file)| {
            let name = java_trimmed(file.name.as_deref().unwrap_or_default());
            if !is_yaml_name(name) {
                return Err(InvalidRuleSet(format!(
                    "\"{}\" is not a YAML file. Semgrep rules are .yaml or .yml.",
                    if name.is_empty() { "(unnamed)" } else { name }
                )));
            }
            let content = file.content.as_deref().unwrap_or_default();
            let bytes = content.len();
            if bytes == 0 {
                return Err(InvalidRuleSet(format!("\"{name}\" is empty.")));
            }
            if bytes > MAX_FILE_BYTES {
                return Err(InvalidRuleSet(format!(
                    "\"{name}\" is {bytes} bytes, over the {MAX_FILE_BYTES} limit for one file."
                )));
            }
            total += bytes;
            if total > MAX_TOTAL_BYTES {
                return Err(InvalidRuleSet(format!(
                    "The upload exceeds {MAX_TOTAL_BYTES} bytes in total."
                )));
            }
            Ok(StoredFile {
                path: format!("rule-{:04}.yaml", index + 1),
                original_name: Some(name.to_owned()),
                content: Some(content.to_owned()),
            })
        })
        .collect()
}

/// `RuleSet.contentHash`: SHA-256 over each generated path and content, NUL after each — never over
/// the upload's own names, so the same rules re-uploaded under other names keep every agent's cache.
#[must_use]
pub fn content_hash(files: &[StoredFile]) -> String {
    let mut joined = String::new();
    for file in files {
        joined.push_str(&file.path);
        joined.push('\0');
        joined.push_str(file.content.as_deref().unwrap_or("null"));
        joined.push('\0');
    }
    sha256_hex(joined.as_bytes())
}

/// Java's `\s`: ASCII whitespace and the vertical tab.
const fn is_java_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\x0B' | b'\x0C' | b'\r')
}

const fn is_id_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/')
}

/// `^\s*-?\s*id:\s*["']?([A-Za-z0-9._\-/]+)["']?\s*$` on the whole line. Every step is forced — an id
/// holds no quote and no space — so a single pass reads it as the backtracking matcher does.
fn rule_id_of_line(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    let mut at = 0;
    let skip_spaces = |mut at: usize| {
        while at < bytes.len() && is_java_space(bytes[at]) {
            at += 1;
        }
        at
    };
    at = skip_spaces(at);
    if bytes.get(at) == Some(&b'-') {
        at += 1;
    }
    at = skip_spaces(at);
    if !bytes[at..].starts_with(b"id:") {
        return None;
    }
    at = skip_spaces(at + 3);
    if matches!(bytes.get(at), Some(b'"' | b'\'')) {
        at += 1;
    }
    let start = at;
    while at < bytes.len() && is_id_byte(bytes[at]) {
        at += 1;
    }
    if at == start {
        return None;
    }
    let id = &line[start..at];
    if matches!(bytes.get(at), Some(b'"' | b'\'')) {
        at += 1;
    }
    (skip_spaces(at) == bytes.len()).then_some(id)
}

/// `RuleSet.ruleIdsIn`: advisory — a rule whose id this does not match still runs.
#[must_use]
pub fn rule_ids_in(content: &str) -> Vec<String> {
    content
        .split('\n')
        .filter_map(rule_id_of_line)
        .map(str::to_owned)
        .collect()
}

/// `RuleSet.ruleIdsOf`: every id of a set, deduplicated, in encounter order.
#[must_use]
pub fn rule_ids_of(files: &[StoredFile]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    files
        .iter()
        .flat_map(|file| rule_ids_in(file.content.as_deref().unwrap_or_default()))
        .filter(|id| seen.insert(id.clone()))
        .collect()
}

/// The bundled rules' ids — they run beside whichever set is active, so their issues lose nothing.
#[must_use]
pub fn bundled_rule_ids() -> Vec<String> {
    rule_ids_in(crate::rules::BUNDLED_SEMGREP)
}

/// What a change of the active set would do to the backlog.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TriageImpact {
    /// Rule ids holding open issues and absent from the new set, sorted.
    pub losing_issues: Vec<String>,
    /// The open issues that resolve at the next scan, with their triage.
    pub affected_issues: i64,
    pub added_rules: i32,
    pub removed_rules: i32,
}

/// `RuleSet.impact`, counted from the issues open now: a resolved issue has nothing left to lose.
#[must_use]
pub fn impact(
    current: &[String],
    next: &[String],
    open_by_rule: &BTreeMap<String, i64>,
) -> TriageImpact {
    let next_set: BTreeSet<&str> = next.iter().map(String::as_str).collect();
    let current_set: BTreeSet<&str> = current.iter().map(String::as_str).collect();
    let (losing, affected): (Vec<&String>, i64) = open_by_rule
        .iter()
        .filter(|(rule, _)| !next_set.contains(rule.as_str()))
        .fold((Vec::new(), 0), |(mut rules, total), (rule, count)| {
            rules.push(rule);
            (rules, total + count)
        });
    let count = |n: usize| i32::try_from(n).unwrap_or(i32::MAX);
    TriageImpact {
        losing_issues: losing.into_iter().cloned().collect(),
        affected_issues: affected,
        added_rules: count(next_set.difference(&current_set).count()),
        removed_rules: count(current_set.difference(&next_set).count()),
    }
}

/// The bundled ids followed by `uploaded`'s, in that order.
fn with_bundled(uploaded: &[String]) -> Vec<String> {
    let mut ids = bundled_rule_ids();
    ids.extend(uploaded.iter().cloned());
    ids
}

/// `RuleSetService.impactOf`: activating `candidate` in place of `active`.
#[must_use]
pub fn activation_impact(
    candidate: &[StoredFile],
    active: Option<&[StoredFile]>,
    open_by_rule: &BTreeMap<String, i64>,
) -> TriageImpact {
    let current = with_bundled(&active.map(rule_ids_of).unwrap_or_default());
    impact(
        &current,
        &with_bundled(&rule_ids_of(candidate)),
        open_by_rule,
    )
}

/// `RuleSetService.deactivationImpact`: back to the bundled rules alone.
#[must_use]
pub fn deactivation_impact(
    active: Option<&[StoredFile]>,
    open_by_rule: &BTreeMap<String, i64>,
) -> TriageImpact {
    let current = with_bundled(&active.map(rule_ids_of).unwrap_or_default());
    impact(&current, &bundled_rule_ids(), open_by_rule)
}

/// A change that would resolve open issues and whose caller did not accept exactly that many: 409
/// `rule-set-activation-loses-issues`, with `affectedIssues` and `losingIssues` as members.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct LosesIssues {
    pub message: String,
    pub impact: TriageImpact,
}

/// The problem code of [`LosesIssues`].
pub const LOSES_ISSUES: &str = "rule-set-activation-loses-issues";

/// What the change is, as the refusal's subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gesture {
    Activation,
    Deactivation,
}

impl Gesture {
    const fn subject(self) -> &'static str {
        match self {
            Self::Activation => "Activating this rule set",
            Self::Deactivation => "Returning to the bundled rules",
        }
    }
}

/// `RuleSetLosesIssuesException.refuseUnlessAccepted`: nothing resolves, or the caller accepted exactly
/// what resolves — **equal, not at least**: a preview taken before new findings arrived authorises the
/// loss it showed and no more.
///
/// # Errors
/// [`LosesIssues`], naming the current count to send back.
pub fn refuse_unless_accepted(
    impact: &TriageImpact,
    accept_losing: Option<i64>,
    gesture: Gesture,
) -> Result<(), LosesIssues> {
    let affected = impact.affected_issues;
    if affected == 0 || accept_losing == Some(affected) {
        return Ok(());
    }
    let rules = &impact.losing_issues;
    let shown = rules.len().min(NAMED_IN_DETAIL);
    let mut named = rules[..shown].join(", ");
    if rules.len() > NAMED_IN_DETAIL {
        named.push_str(&format!(" and {} more", rules.len() - NAMED_IN_DETAIL));
    }
    let stale = accept_losing.map_or_else(String::new, |accepted| {
        format!(" You accepted {accepted}; the backlog reads {affected} now.")
    });
    Err(LosesIssues {
        message: format!(
            "{} resolves {affected} open issue(s) at the next scan, with their triage: {} rule(s) holding them leave — {named}.{stale} Send acceptLosing: {affected} to go ahead.",
            gesture.subject(),
            rules.len()
        ),
        impact: impact.clone(),
    })
}

/// `acceptedLoss`: the loss in the audit entry, written by the server from its own count, before the
/// note — the description is cut at 255 characters and the number must survive the cut.
#[must_use]
pub fn accepted_loss(accepted: &TriageImpact) -> String {
    if accepted.affected_issues == 0 {
        return "No open issue resolves.".to_owned();
    }
    format!(
        "Accepted loss: {} open issue(s), {} rule(s): {}.",
        accepted.affected_issues,
        accepted.losing_issues.len(),
        accepted.losing_issues.join(", ")
    )
}

/// `POST /api/v1/rule-sets/{id}/activate`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ActivateRequest {
    /// What the operator was shown when they confirmed.
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub accept_losing: Option<i64>,
}

/// `POST /api/v1/rule-sets/deactivate`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DeactivateRequest {
    #[serde(default)]
    pub accept_losing: Option<i64>,
}

/// The note as kept: absent when blank, trimmed otherwise, and bounded as its `text` column.
///
/// # Errors
/// [`InvalidRuleSet`] past the column.
pub fn activation_note(note: Option<&str>) -> Result<Option<String>, InvalidRuleSet> {
    let Some(note) = note.filter(|n| !vectispire_kernel::text::java_strip(n).is_empty()) else {
        return Ok(None);
    };
    let note = java_trimmed(note);
    if note.encode_utf16().count() > MAX_NOTE_LENGTH {
        return Err(InvalidRuleSet(format!(
            "The activation note is longer than {MAX_NOTE_LENGTH} characters."
        )));
    }
    Ok(Some(note.to_owned()))
}

/// A stored set as the screen lists it — everything but the rules themselves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RuleSetSummary {
    pub id: i64,
    pub name: String,
    pub content_hash: String,
    pub rule_count: i32,
    pub file_count: i32,
    pub size_bytes: i64,
    /// The one set the scans run beside the bundled rules.
    pub active: bool,
    pub uploaded_by: Option<String>,
    pub uploaded_at: Instant,
    pub activation_note: Option<String>,
}

/// `POST /api/v1/rule-sets`'s answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Uploaded {
    pub id: i64,
    pub content_hash: String,
    pub rule_count: i32,
    pub file_count: i32,
    /// The rules declaring `subcategory: audit` the default filter left out — 0 when kept on request or when
    /// there were none. Rust's: said in the answer so a smaller set than uploaded is never a surprise.
    #[serde(default)]
    pub audit_rules_left_out: i32,
    /// The rules declaring `confidence: LOW` the default filter left out. A rule both audit and low counts in
    /// both.
    #[serde(default)]
    pub low_confidence_rules_left_out: i32,
}

/// `POST /api/v1/rule-sets/{id}/activate`'s answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Activated {
    pub id: i64,
    pub content_hash: String,
}

/// The stored rules of a set that no longer read back — distinct from "no set is active", which would
/// silently narrow every scan to the bundled rule.
#[must_use]
pub fn unreadable(id: i64) -> InvalidRuleSet {
    InvalidRuleSet(format!("The stored rules of set {id} cannot be read back."))
}

// ------------------------------------------------------------------ coverage

wire_enum! {
    /// Whether the installed rules reach the code in the estate.
    pub enum CoverageState {
        /// Only what Vectispire ships: one pattern, one language.
        Unconfigured => "unconfigured",
        /// Rules are present, and an ecosystem of the estate has none.
        Partial => "partial",
        Covered => "covered",
    }
}

/// `GET /api/v1/rule-sets/coverage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Coverage {
    pub state: CoverageState,
    pub languages_with_rules: Vec<String>,
    pub ecosystems_in_estate: Vec<String>,
    /// Ecosystems present with no rule; empty unless partial.
    pub uncovered: Vec<String>,
    pub rule_files: i64,
    /// How the installed code-analysis rules declare their OWASP category — the rules tagged with another
    /// edition counted with their reason rather than left to be discovered category by category.
    #[serde(default)]
    pub owasp: crate::owasp_tag::OwaspTagging,
}

/// The ecosystem mapped to the rule directory that would cover it; one absent here is never reported.
fn covering_language(ecosystem: &str) -> Option<&'static str> {
    Some(match ecosystem {
        "maven" | "gradle" => "java",
        "npm" => "javascript",
        "pypi" => "python",
        "golang" | "go" => "go",
        "cargo" => "rust",
        "nuget" => "csharp",
        "composer" => "php",
        "gem" => "ruby",
        _ => return None,
    })
}

/// `semgrep/<language>/…` → the language, lowercased; Semgrep's tree only.
fn rule_directory(path: &str) -> Option<String> {
    let segments: Vec<&str> = path
        .split(['/', '\\'])
        .filter(|s| !vectispire_kernel::text::java_strip(s).is_empty())
        .collect();
    (segments.len() >= 3 && segments[0].eq_ignore_ascii_case("semgrep"))
        .then(|| segments[1].to_lowercase())
}

/// `pkg:maven/…` → `maven`.
fn ecosystem_of(purl: &str) -> Option<String> {
    let rest = purl.strip_prefix("pkg:")?;
    let slash = rest.find('/')?;
    (slash > 0).then(|| rest[..slash].to_lowercase())
}

/// `RuleCoverage.assess` without the OWASP tally: the languages the installed rules read, the ecosystems
/// the inventory names, and which of those no rule covers.
struct Assessed {
    state: CoverageState,
    languages: BTreeSet<String>,
    ecosystems: BTreeSet<String>,
    /// Empty unless partial: with only the shipped rule installed, nothing is said to be missing.
    uncovered: Vec<String>,
    rule_files: usize,
}

fn assessed(active: &[StoredFile], purl_types: &[String]) -> Assessed {
    let paths: Vec<String> = BUNDLED
        .iter()
        .map(|p| (*p).to_owned())
        .chain(active.iter().map(StoredFile::rule_tree_path))
        .collect();
    let languages: BTreeSet<String> = paths.iter().filter_map(|p| rule_directory(p)).collect();
    let ecosystems: BTreeSet<String> = purl_types.iter().filter_map(|p| ecosystem_of(p)).collect();
    let uncovered: BTreeSet<String> = ecosystems
        .iter()
        .filter(|e| covering_language(e).is_some_and(|l| !languages.contains(l)))
        .cloned()
        .collect();
    let only_bundled =
        languages.is_empty() || languages.iter().eq(std::iter::once(&"python".to_owned()));
    let state = if only_bundled {
        CoverageState::Unconfigured
    } else if uncovered.is_empty() {
        CoverageState::Covered
    } else {
        CoverageState::Partial
    };
    Assessed {
        state,
        languages,
        ecosystems,
        uncovered: if state == CoverageState::Partial {
            uncovered.into_iter().collect()
        } else {
            Vec::new()
        },
        rule_files: paths.len(),
    }
}

impl Coverage {
    /// `RuleCoverage.assess`: the bundled files and the active set's (by their uploaded paths), against
    /// the package ecosystems the inventory holds.
    #[must_use]
    pub fn assess(active: &[StoredFile], purl_types: &[String]) -> Self {
        let assessed = assessed(active, purl_types);
        Self {
            state: assessed.state,
            languages_with_rules: assessed.languages.into_iter().collect(),
            ecosystems_in_estate: assessed.ecosystems.into_iter().collect(),
            uncovered: assessed.uncovered,
            rule_files: i64::try_from(assessed.rule_files).unwrap_or(i64::MAX),
            owasp: crate::owasp_tag::installed(active).tagging,
        }
    }
}

/// The ecosystems of one target's inventory that no installed rule covers — `RuleCoverageService
/// .uncoveredEcosystemsOf`, what the gate's coverage rule fails on. Empty when the target has no
/// inventory, and while only the shipped rule is installed: an instance nobody configured is
/// `unconfigured`, not partial, and Java fails no build for it.
///
/// **In the order of their names.** Java hands the gate `List.copyOf` of a `Set.copyOf`, whose iteration
/// order is salted per JVM run: two ecosystems come out in either order from one start to the next. The
/// order of the sorted set it was copied from is one of those, and the one a reader can predict.
#[must_use]
pub fn uncovered_ecosystems(active: &[StoredFile], purl_types: &[String]) -> Vec<String> {
    if purl_types.is_empty() {
        return Vec::new();
    }
    assessed(active, purl_types).uncovered
}

/// [`uncovered_ecosystems`] for every target with an inventory, from the estate's rows (a target and a
/// package type each) — `RuleCoverageService.uncoveredEcosystemsByTarget`, what the security overview
/// judges each target with. A target with nothing uncovered is absent, as in Java: a miss and a clean
/// answer read the same.
#[must_use]
pub fn uncovered_by_target(
    active: &[StoredFile],
    rows: &[(ScanTarget, String)],
) -> HashMap<ScanTarget, Vec<String>> {
    let mut by_target: HashMap<ScanTarget, Vec<String>> = HashMap::new();
    for (target, purl_type) in rows {
        by_target
            .entry(*target)
            .or_default()
            .push(purl_type.clone());
    }
    by_target
        .into_iter()
        .filter_map(|(target, types)| {
            let gaps = assessed(active, &types).uncovered;
            (!gaps.is_empty()).then_some((target, gaps))
        })
        .collect()
}

/// The active set as stored, its rules read back only when coverage is asked — what the security
/// overview is handed beside the inventory's rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSet {
    pub id: i64,
    /// `t_semgrep_rule_set.files`, the JSON array.
    pub files: String,
}

impl ActiveSet {
    /// The set's rules, or Java's refusal that they no longer read back — never the bundled rule alone,
    /// which would silently narrow what the coverage rule measures.
    ///
    /// # Errors
    /// The stored array does not parse.
    pub fn files(&self) -> Result<Vec<StoredFile>, InvalidRuleSet> {
        crate::rules::read_files(&self.files).ok_or_else(|| unreadable(self.id))
    }
}

/// The rules beside the bundled ones: none without an active set.
///
/// # Errors
/// The active set's stored rules do not parse.
pub fn installed(active: Option<&ActiveSet>) -> Result<Vec<StoredFile>, InvalidRuleSet> {
    active.map_or_else(|| Ok(Vec::new()), ActiveSet::files)
}

#[cfg(test)]
mod tests;
