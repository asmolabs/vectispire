//! Standing triage rules (decision 0050) — Java's `PathGlob`, `TriageRuleState`, `TriageRuleTerms`,
//! `TriageRuleView` and the sentences `TriageRuleService` and `StandingRuleApplication` write.
//!
//! **A triage decision written in advance for the issues that do not exist yet.** The sync applies the
//! oldest active rule that matches to the issues **it creates** — never to one that already existed, never
//! over a decision — and the rule changes the triage, never the set of findings: a ruled issue is open,
//! counted as seen and resolved like any other (decision 0007 holds because the rule touches nothing found).
//!
//! **Pure**, for the reason `crate::triage` is: vocabulary rules, a glob and date arithmetic, which have to
//! be testable exhaustively with no database. The storage applies the result to rows; the service decides
//! who may do what.
//!
//! **A rule is never edited.** Changing a match, a scope or a decision is retiring the rule and proposing
//! another, so a history entry naming rule 42 always means what rule 42 said. Nothing here offers a change.

use crate::account_admin::AccountGesture;
use crate::exports::disposition::VexJustification;
use crate::issue::{FindingType, TriageStatus};
use crate::issue_view::IssueView;
use crate::target::ScanTarget;
use crate::triage::MAX_COMMENT_LENGTH;
use serde::{Deserialize, Serialize};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::text::java_strip;
use vectispire_kernel::wire_enum;

/// A rule's review date is at most a year away: a class of findings is judged again at least yearly.
pub const MAX_REVIEW_DAYS: i64 = 365;
/// And at most a quarter for a `secret` rule (§5): a credential that slipped through comes back to someone.
pub const MAX_SECRET_REVIEW_DAYS: i64 = 90;
/// The issue's identifier column. A rule names the scanner's value exactly, and none longer is stored.
pub const MAX_IDENTIFIER_LENGTH: usize = 255;
/// The issue's tool column.
pub const MAX_TOOL_LENGTH: usize = 200;
/// As long as the issue's own path column: a pattern longer than any stored path names nothing more.
pub const MAX_GLOB_LENGTH: usize = 500;
/// The preview's ceiling, as the backlog page's and the bulk triage's: what a person can read and then decide.
pub const MAX_MATCHES: usize = 500;
/// The one sentence a refused rule gets — absent, or its scope hidden from the caller.
pub const RULE_NOT_FOUND: &str = "Triage rule not found.";

const ANY_DIRECTORIES: &str = "**";

/// Something a rule may not say, in a sentence meant to be shown as it stands: 400.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct InvalidRule(pub String);

fn invalid<T>(sentence: impl Into<String>) -> Result<T, InvalidRule> {
    Err(InvalidRule(sentence.into()))
}

/// Java's `String.length()`: what the columns and the sentences count.
fn utf16_len(value: &str) -> usize {
    value.encode_utf16().count()
}

/// `blankToNull(value).strip()`.
fn blank_to_none(value: Option<&str>) -> Option<&str> {
    value.map(java_strip).filter(|v| !v.is_empty())
}

// ------------------------------------------------------------------ the glob

/// A glob over a repository-relative path: `**` for any number of directories, `*` for any run of
/// characters inside one segment, `?` for one character, and literal segments. Nothing else.
///
/// **Not a regular expression, and not compiled into one.** The pattern is matched against values a
/// scanner wrote — a path the analysed repository chose — and a regular expression is a denial of service
/// waiting for its input. The matcher walks the pattern's segments against the path's with a table of
/// `pattern × path` cells, each segment compared by the same table over its characters: the cost is bounded
/// by the product of the two lengths whatever either holds.
///
/// **Refused rather than read leniently**: a bracket or a brace is not a class or an alternation here, and
/// reading it as a literal would give a person a rule that matches something else than they meant.
///
/// **A finding with no path** — a vulnerability in a package — has no segment at all: only `**` alone
/// covers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathGlob {
    pattern: String,
    segments: Vec<String>,
}

impl PathGlob {
    /// Reads a pattern, or refuses it with a sentence the person who typed it can act on.
    pub fn parse(pattern: Option<&str>) -> Result<Self, InvalidRule> {
        let Some(trimmed) = blank_to_none(pattern) else {
            return invalid("A rule names the paths it covers: a glob such as src/test/**.");
        };
        if utf16_len(trimmed) > MAX_GLOB_LENGTH {
            return invalid(format!(
                "The path glob is longer than {MAX_GLOB_LENGTH} characters."
            ));
        }
        if trimmed.starts_with('/') {
            return invalid(
                "The path glob is relative to the repository: write src/test/** rather than /src/test/**.",
            );
        }
        if trimmed.contains('\\') {
            return invalid("The path glob separates directories with /, never with a backslash.");
        }
        for reserved in ['[', ']', '{', '}'] {
            if trimmed.contains(reserved) {
                return invalid(format!(
                    "The path glob supports **, * and ? only: \"{reserved}\" is neither a character class nor an alternation here."
                ));
            }
        }
        let mut segments: Vec<String> = Vec::new();
        for segment in trimmed.split('/') {
            if segment.is_empty() {
                return invalid("The path glob has an empty segment: no //, and no / at its end.");
            }
            if segment == "." || segment == ".." {
                return invalid("The path glob names no . or .. segment.");
            }
            if segment.contains(ANY_DIRECTORIES) && segment != ANY_DIRECTORIES {
                return invalid(
                    "** stands for whole directories and is a segment of its own: write **/test rather than **test.",
                );
            }
            // Two in a row say what one says, and each costs the matcher a column.
            if segment == ANY_DIRECTORIES && segments.last().is_some_and(|s| s == ANY_DIRECTORIES) {
                continue;
            }
            segments.push(segment.to_owned());
        }
        Ok(Self {
            pattern: trimmed.to_owned(),
            segments,
        })
    }

    /// The pattern as written, trimmed: what the rule stores and shows.
    #[must_use]
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// Whether the pattern names a directory: a segment with no wildcard followed by another one —
    /// `src/test/**`, `**/fixtures/*.json`. `**`, `*`, `**/*.json` and `**/config.json` name none. What a
    /// `secret` rule must carry (§5): one glob must not settle every leak of a repository.
    #[must_use]
    pub fn names_a_directory(&self) -> bool {
        let count = self.segments.len();
        self.segments
            .iter()
            .take(count.saturating_sub(1))
            .any(|segment| is_literal(segment))
    }

    /// Whether the path is covered. `path` is a scanner's, whole — never the column's clipped copy. A
    /// leading `./` or `/` is read as the repository's root; `None` or blank is no path at all, which only
    /// `**` covers.
    #[must_use]
    pub fn matches(&self, path: Option<&str>) -> bool {
        let parts = segments_of(path);
        let (rows, columns) = (self.segments.len(), parts.len());
        // reachable[i][j]: the first i segments of the pattern match the first j of the path.
        let mut reachable = vec![vec![false; columns + 1]; rows + 1];
        reachable[0][0] = true;
        for i in 1..=rows {
            let segment = &self.segments[i - 1];
            let any_directories = segment == ANY_DIRECTORIES;
            for j in 0..=columns {
                reachable[i][j] = if any_directories {
                    // Zero directories, or one more than the cell to the left already allowed.
                    reachable[i - 1][j] || (j > 0 && reachable[i][j - 1])
                } else {
                    j > 0 && reachable[i - 1][j - 1] && segment_matches(segment, parts[j - 1])
                };
            }
        }
        reachable[rows][columns]
    }
}

impl std::fmt::Display for PathGlob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.pattern)
    }
}

fn segments_of(path: Option<&str>) -> Vec<&str> {
    let Some(mut relative) = blank_to_none(path) else {
        return Vec::new();
    };
    while let Some(rest) = relative.strip_prefix("./") {
        relative = rest;
    }
    while let Some(rest) = relative.strip_prefix('/') {
        relative = rest;
    }
    relative
        .split('/')
        .filter(|part| !part.is_empty())
        .collect()
}

/// `*` and `?` inside one segment, by the same bounded table over characters.
fn segment_matches(glob: &str, name: &str) -> bool {
    let glob: Vec<char> = glob.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let mut reachable = vec![vec![false; name.len() + 1]; glob.len() + 1];
    reachable[0][0] = true;
    for i in 1..=glob.len() {
        for j in 0..=name.len() {
            reachable[i][j] = match glob[i - 1] {
                '*' => reachable[i - 1][j] || (j > 0 && reachable[i][j - 1]),
                '?' => j > 0 && reachable[i - 1][j - 1],
                wanted => j > 0 && reachable[i - 1][j - 1] && name[j - 1] == wanted,
            };
        }
    }
    reachable[glob.len()][name.len()]
}

fn is_literal(segment: &str) -> bool {
    !segment.contains('*') && !segment.contains('?')
}

// ------------------------------------------------------------------ state

wire_enum! {
    /// Where a standing triage rule stands (`t_triage_rule.state`, §6). **Only `active` decides anything**:
    /// what happens to the issues a rule already settled is the verb's, not the state's.
    pub enum TriageRuleState {
        /// Proposed, waiting for a second person (four-eyes, or a secret rule whatever the setting).
        PendingApproval => "pending_approval",
        /// Approved — or proposed by somebody who could approve it alone: settles the new issues it matches.
        Active => "active",
        /// Stopped by a person: decides nothing new; its issues keep their decision until their review date.
        Retired => "retired",
        /// Withdrawn by a person: decides nothing new, and its issues went back under review when it was.
        Revoked => "revoked",
        /// Its review date passed: decides nothing new; its issues come back through the triage expiry.
        Lapsed => "lapsed",
        /// Turned down by the approver, or withdrawn by its proposer before anybody approved it.
        Refused => "refused",
    }
}

impl TriageRuleState {
    /// Whether a rule in this state settles the issues a scan creates. One state, so that a state a later
    /// version adds decides nothing by default.
    #[must_use]
    pub const fn applies_to_new_issues(self) -> bool {
        matches!(self, Self::Active)
    }

    /// The state a request names, or the sentence a 400 carries; blank is every state.
    pub fn filter(value: Option<&str>) -> Result<Option<Self>, InvalidRule> {
        let Some(value) = blank_to_none(value) else {
            return Ok(None);
        };
        Self::from_wire(value).map(Some).ok_or_else(|| {
            InvalidRule(format!(
                "Unknown rule state: {}.",
                Self::ALL
                    .iter()
                    .map(|s| s.wire_name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })
    }
}

// ------------------------------------------------------------------ terms

/// What a person asks for, as the request spells it: wire names, and nothing judged yet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proposal {
    pub kind: Option<String>,
    pub identifier: Option<String>,
    pub path: Option<String>,
    pub tool: Option<String>,
    pub status: Option<String>,
    pub justification: Option<String>,
    pub comment: Option<String>,
    pub expires_at: Option<Instant>,
}

/// A finding as a rule reads it: its type's wire name, its identifier, its path and its tool key, whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate<'a> {
    pub kind: &'a str,
    pub identifier: Option<&'a str>,
    pub path: Option<&'a str>,
    pub tool: Option<&'a str>,
}

/// Which findings a rule decides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub kind: FindingType,
    /// `None` when the rule covers every identifier of its type (never for a secret).
    pub identifier: Option<String>,
    pub path: PathGlob,
    /// `None` unless the type is tool-scoped.
    pub tool: Option<String>,
}

impl Match {
    /// Whether a finding is covered — read on the scanner's own values, the ones its fingerprint is computed
    /// from, before anything clips them for a column.
    #[must_use]
    pub fn matches(&self, finding: &Candidate<'_>) -> bool {
        if self.kind.wire_name() != finding.kind {
            return false;
        }
        if let Some(identifier) = &self.identifier
            && finding.identifier != Some(identifier.as_str())
        {
            return false;
        }
        if let Some(tool) = &self.tool
            && finding.tool != Some(tool.as_str())
        {
            return false;
        }
        self.path.matches(finding.path)
    }

    /// The match a stored rule says, or `None` for a row that no longer reads — a type this version does not
    /// know, a glob written around the validation. Such a rule applies to nothing: the issue stays under
    /// review, which is the side a doubt falls on.
    #[must_use]
    pub fn stored(
        kind: &str,
        identifier: Option<&str>,
        path_glob: &str,
        tool: Option<&str>,
    ) -> Option<Self> {
        Some(Self {
            kind: FindingType::from_wire(kind)?,
            identifier: identifier.map(str::to_owned),
            path: PathGlob::parse(Some(path_glob)).ok()?,
            tool: tool.map(str::to_owned),
        })
    }
}

/// What a rule decides: the fields `Decision::decide` validates, with an absolute review date.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleDecision {
    pub status: TriageStatus,
    pub justification: Option<VexJustification>,
    pub comment: String,
    pub expires_at: Instant,
}

/// A proposal that passed: what the rule will say for as long as it exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terms {
    pub matching: Match,
    pub decision: RuleDecision,
}

impl Terms {
    /// Whether the rule takes two people whatever `triage_four_eyes_required` says (§5): a secret rule
    /// settles leaks nobody has seen, and nothing on the control plane can tell a placeholder from a live
    /// credential.
    #[must_use]
    pub fn always_takes_two_people(&self) -> bool {
        self.matching.kind == FindingType::Secret
    }
}

/// Validates a proposal, refusing anything a rule may not say — Java's `TriageRuleTerms.validate`, its
/// order of refusals and its sentences kept. `as_of` is the moment of the proposal, from which the review
/// date is bounded.
pub fn validate(proposal: &Proposal, as_of: Instant) -> Result<Terms, InvalidRule> {
    let Some(kind) = blank_to_none(proposal.kind.as_deref()).and_then(FindingType::from_wire)
    else {
        return invalid(format!(
            "A rule names one finding type: {}.",
            FindingType::ALL
                .iter()
                .map(|t| t.wire_name())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    };
    let secret = kind == FindingType::Secret;

    let identifier = blank_to_none(proposal.identifier.as_deref());
    if identifier.is_some_and(|i| utf16_len(i) > MAX_IDENTIFIER_LENGTH) {
        return invalid(format!(
            "The identifier is longer than {MAX_IDENTIFIER_LENGTH} characters."
        ));
    }
    if secret && identifier.is_none() {
        // §5.1: one gitleaks rule, never all of them. A private-key or a cloud-provider rule matching under
        // a test directory is still a person's decision.
        return invalid(
            "A secret rule names one scanner rule exactly (generic-api-key, jwt…): a rule over every kind of secret is refused.",
        );
    }

    let tool = blank_to_none(proposal.tool.as_deref());
    if kind.tool_scoped() && tool.is_none() {
        return invalid(format!(
            "A {kind} rule names the tool key its findings carry (plugin:<id> or import:<source>/<tool>): the same rule id means another check in another tool."
        ));
    }
    if !kind.tool_scoped() && tool.is_some() {
        return invalid(format!(
            "A tool key narrows only a plugin's or an imported finding; a {kind} finding carries none, and the rule would match nothing."
        ));
    }
    if tool.is_some_and(|t| utf16_len(t) > MAX_TOOL_LENGTH) {
        return invalid(format!(
            "The tool key is longer than {MAX_TOOL_LENGTH} characters."
        ));
    }

    let path = PathGlob::parse(proposal.path.as_deref())?;
    if secret && !path.names_a_directory() {
        // §5.2: `**`, `*`, `**/*.json` would settle every leak of the repository; a directory is the class.
        return invalid(
            "A secret rule names a directory in its path (src/test/**, **/fixtures/**): a pattern without one would settle every leak of the scope.",
        );
    }

    let decision = decide(proposal, secret, as_of)?;
    Ok(Terms {
        matching: Match {
            kind,
            identifier: identifier.map(str::to_owned),
            path,
            tool: tool.map(str::to_owned),
        },
        decision,
    })
}

fn decide(proposal: &Proposal, secret: bool, as_of: Instant) -> Result<RuleDecision, InvalidRule> {
    let status = blank_to_none(proposal.status.as_deref()).and_then(TriageStatus::from_wire);
    if status == Some(TriageStatus::Fixed) {
        return invalid(
            "A rule cannot declare fixed: it cannot know that a finding not yet seen has been repaired.",
        );
    }
    // A rule that only marks `affected` saves nobody a decision, and `pending_approval` is the rule's own
    // state, not a decision it repeats.
    let status = match status {
        Some(s @ (TriageStatus::NotAffected | TriageStatus::WillNotFix)) => s,
        _ => return invalid("A rule settles what it matches: not_affected or will_not_fix."),
    };

    let justification = match blank_to_none(proposal.justification.as_deref()) {
        None => None,
        Some(name) => Some(VexJustification::from_wire(name).ok_or_else(|| {
            InvalidRule(format!(
                "Unknown VEX justification: {}.",
                VexJustification::ALL
                    .iter()
                    .map(|j| j.wire_name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })?),
    };
    // The same two sentences `Decision::decide` refuses with, for the same reasons: an exported
    // not_affected without its justification is an invalid VEX statement, and an accepted risk is no
    // argument that the product is not affected (decision 0041).
    if status == TriageStatus::NotAffected && justification.is_none() {
        return invalid("A justification is required for this triage status (VEX requirement).");
    }
    if status == TriageStatus::WillNotFix && justification.is_some() {
        return invalid(
            "A risk accepted carries no VEX justification: it is not an argument that the product is not affected.",
        );
    }

    let Some(comment) = blank_to_none(proposal.comment.as_deref()) else {
        return invalid(
            "A rule says why the class of findings it settles is harmless: the comment is required.",
        );
    };
    if utf16_len(comment) > MAX_COMMENT_LENGTH {
        return invalid(format!(
            "The comment is longer than {MAX_COMMENT_LENGTH} characters."
        ));
    }

    let Some(expires_at) = proposal.expires_at else {
        return invalid(
            "A rule carries a review date: it is judged again then, and its issues come back under review.",
        );
    };
    if expires_at <= as_of {
        return invalid("The review date is in the future.");
    }
    let max_days = if secret {
        MAX_SECRET_REVIEW_DAYS
    } else {
        MAX_REVIEW_DAYS
    };
    if expires_at > as_of + Duration::days(max_days) {
        return invalid(if secret {
            format!("A secret rule is reviewed at most {MAX_SECRET_REVIEW_DAYS} days from today.")
        } else {
            format!("A rule is reviewed at most {MAX_REVIEW_DAYS} days from today.")
        });
    }
    Ok(RuleDecision {
        status,
        justification,
        comment: comment.to_owned(),
        expires_at,
    })
}

/// A reason given to refuse, retire or revoke: optional, trimmed, bounded like a comment.
pub fn bounded_reason(reason: Option<&str>) -> Result<Option<String>, InvalidRule> {
    let why = blank_to_none(reason);
    if why.is_some_and(|w| utf16_len(w) > MAX_COMMENT_LENGTH) {
        return invalid(format!(
            "The reason is longer than {MAX_COMMENT_LENGTH} characters."
        ));
    }
    Ok(why.map(str::to_owned))
}

/// ` ("why")`, or nothing — how the audit trail quotes a reason.
#[must_use]
pub fn reason_suffix(why: Option<&str>) -> String {
    why.map_or_else(String::new, |why| format!(" (\"{why}\")"))
}

// ------------------------------------------------------------------ the wire

/// `POST /api/v1/triage-rules`: a rule as proposed — its match, its decision and its scope.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProposeTriageRuleRequest {
    /// One finding type: `secret`, `sast`, `iac`, `vulnerability`…
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    /// The scanner's rule id, matched exactly — required for `secret`.
    #[serde(default)]
    pub identifier: Option<String>,
    /// A glob of `**`, `*` and `?` over the repository-relative path; for `secret` it names a directory.
    #[serde(default)]
    pub path: Option<String>,
    /// The tool key — required for `plugin` and `imported`, refused for every other type.
    #[serde(default)]
    pub tool: Option<String>,
    /// `not_affected` (with its justification) or `will_not_fix` (without one).
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub justification: Option<String>,
    /// Why the class of findings is harmless — required.
    #[serde(default)]
    pub comment: Option<String>,
    /// The absolute review date, as an ISO-8601 instant: at most 365 days away, 90 for `secret`.
    #[serde(default)]
    pub expires_at: Option<Instant>,
    /// Exactly one of `repositoryId` and `projectId`: the rule's scope.
    #[serde(default)]
    pub repository_id: Option<i64>,
    #[serde(default)]
    pub project_id: Option<i64>,
}

impl ProposeTriageRuleRequest {
    /// The terms half of the request, as [`validate`] reads it.
    #[must_use]
    pub fn proposal(&self) -> Proposal {
        Proposal {
            kind: self.kind.clone(),
            identifier: self.identifier.clone(),
            path: self.path.clone(),
            tool: self.tool.clone(),
            status: self.status.clone(),
            justification: self.justification.clone(),
            comment: self.comment.clone(),
            expires_at: self.expires_at,
        }
    }

    /// The scope: exactly one repository or one project — never both, never the whole estate.
    pub fn scope(&self) -> Result<RuleScope, InvalidRule> {
        match (self.repository_id, self.project_id) {
            (Some(id), None) => Ok(RuleScope::Repository(id)),
            (None, Some(id)) => Ok(RuleScope::Project(id)),
            _ => invalid(
                "A rule covers exactly one repository or one project — never both, and never the whole estate.",
            ),
        }
    }
}

/// Why a rule is refused, retired or revoked — optional, kept on the rule and in the audit trail.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct EndTriageRuleRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

/// What a rule covers: one repository, or one project — every repository and image filed in it when a scan
/// creates an issue, read then, so a repository filed in later is covered and one moved out is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleScope {
    Repository(i64),
    Project(i64),
}

impl std::fmt::Display for RuleScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Repository(id) => write!(f, "repository {id}"),
            Self::Project(id) => write!(f, "project {id}"),
        }
    }
}

/// A standing triage rule as it crosses the API: the row's fields, and none of the row. The proposer's
/// account id stays out: the approver's independence reads it, a reader is shown the name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TriageRuleView {
    pub id: i64,
    /// `pending_approval`, `active`, `retired`, `revoked`, `lapsed` or `refused`. Only `active` settles the
    /// new issues it matches; an unknown value decides nothing.
    pub state: String,
    /// The finding type the rule covers.
    pub finding_type: String,
    /// The scanner's rule id, matched exactly; `null` when the rule covers every identifier of its type.
    pub identifier: Option<String>,
    /// A glob over the repository-relative path; a finding with no path is matched only by `**` alone.
    pub path_glob: String,
    /// The tool key of a plugin's or an import's finding; `null` for every other type.
    pub tool: Option<String>,
    /// The repository the rule covers; `null` when it covers a project.
    pub repository_id: Option<i64>,
    /// The project the rule covers; `null` when it covers a repository.
    pub project_id: Option<i64>,
    /// The settling status the rule writes: `not_affected` or `will_not_fix`.
    pub status: String,
    /// The VEX justification, with `not_affected`; `null` with `will_not_fix`.
    pub justification: Option<String>,
    pub comment: String,
    /// The rule's review date, which each issue it settles takes as its own.
    pub expires_at: Instant,
    pub proposed_by: String,
    pub proposed_at: Instant,
    /// Who made the rule active; `null` while it waits, and on a rule refused.
    pub approved_by: Option<String>,
    pub approved_at: Option<Instant>,
    /// How it was approved: `four_eyes` — by somebody other than its proposer, from 2.1 always — or `legacy`,
    /// made active under 2.0, when an approver's own proposal was active at once. `null` while it waits.
    #[serde(default)]
    pub approval: Option<String>,
    /// Who refused, retired or revoked it; `null` while it stands, and on a lapse, which nobody decided.
    pub ended_by: Option<String>,
    pub ended_at: Option<Instant>,
    /// Why, in the words of whoever ended it; on a lapse, that its review date passed.
    pub ended_reason: Option<String>,
}

impl TriageRuleView {
    /// The state as this version reads it; an unknown one decides nothing.
    #[must_use]
    pub fn known_state(&self) -> Option<TriageRuleState> {
        TriageRuleState::from_wire(&self.state)
    }

    /// The scope the row names; `None` only on a row the check constraint should have refused.
    #[must_use]
    pub const fn scope(&self) -> Option<RuleScope> {
        match (self.repository_id, self.project_id) {
            (Some(id), _) => Some(RuleScope::Repository(id)),
            (None, Some(id)) => Some(RuleScope::Project(id)),
            (None, None) => None,
        }
    }

    /// The match as stored ([`Match::stored`]).
    #[must_use]
    pub fn matching(&self) -> Option<Match> {
        Match::stored(
            &self.finding_type,
            self.identifier.as_deref(),
            &self.path_glob,
            self.tool.as_deref(),
        )
    }

    /// Whether the rule is about secrets: two people always, mutual independence.
    #[must_use]
    pub fn is_secret(&self) -> bool {
        self.finding_type == FindingType::Secret.wire_name()
    }

    /// What the rule says, in one line for the audit trail and the SOC — Java's `TriageRuleService.describe`.
    #[must_use]
    pub fn describe(&self) -> String {
        let scope = self
            .scope()
            .map_or_else(|| "project null".to_owned(), |s| s.to_string());
        let identifier = self
            .identifier
            .as_deref()
            .map_or_else(String::new, |i| format!(" {i}"));
        let tool = self
            .tool
            .as_deref()
            .map_or_else(String::new, |t| format!(" from {t}"));
        let justification = self
            .justification
            .as_deref()
            .map_or_else(String::new, |j| format!(" ({j})"));
        format!(
            "on {scope}, {}{identifier}{tool} at {} -> {}{justification}, review on {}",
            self.finding_type,
            self.path_glob,
            self.status,
            self.expires_at.offset_date_time().date()
        )
    }

    /// `not_affected (component_not_present)`: the decision as a sentence names it.
    #[must_use]
    pub fn decision(&self) -> String {
        self.justification
            .as_deref()
            .map_or_else(|| self.status.clone(), |j| format!("{} ({j})", self.status))
    }
}

/// `GET /api/v1/triage-rules/{id}/matches`: the open issues under review a rule would have matched, for a
/// person to read before deciding them through the bulk triage, under their own name — the rule never
/// applies to an issue that already exists (§6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TriageRuleMatches {
    pub rule_id: i64,
    pub issues: Vec<IssueView>,
    /// More matched than [`MAX_MATCHES`]: the list is the first of them by id.
    pub truncated: bool,
}

// ------------------------------------------------------------------ refusals

/// `triage-rule-state`: approving what is not waiting, retiring what is not active.
pub const STATE: &str = "triage-rule-state";
/// `triage-rule-changed-meanwhile`: two gestures on one rule at the same moment; the second is refused.
pub const CHANGED_MEANWHILE: &str = "triage-rule-changed-meanwhile";

/// Why a gesture on a rule is refused, beyond its input — each with the status and code Java answers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleRefusal {
    /// 400.
    #[error(transparent)]
    Invalid(#[from] InvalidRule),
    /// 404: absent, or its scope hidden from the caller — the words of an absent one.
    #[error("{0}")]
    NotFound(String),
    /// 403: a role that may not make this gesture.
    #[error("{0}")]
    Forbidden(String),
    /// 409 [`STATE`].
    #[error("{0}")]
    State(String),
    /// 409 [`CHANGED_MEANWHILE`].
    #[error(
        "The rule changed while this was being recorded — somebody else acted on it first. Nothing was recorded: read it again."
    )]
    ChangedMeanwhile,
    /// 409 `approver-not-independent`.
    #[error(
        "{requester} {} within the last {window_days} days, so you cannot approve what {requester} proposed: four-eyes needs an approver independent of the proposer. Somebody else has to approve it.",
        done(*.gesture)
    )]
    NotIndependent {
        requester: String,
        gesture: AccountGesture,
        window_days: i64,
    },
    /// 409 `approver-not-independent`, the other way: the approver administered the proposer's account.
    #[error(
        "You {} within the last {window_days} days, so you cannot approve what {requester} proposed: a secret rule needs two people independent of each other. Somebody else has to approve it.",
        done_to(*.gesture, requester)
    )]
    AdministeredTheProposer {
        requester: String,
        gesture: AccountGesture,
        window_days: i64,
    },
    /// 409 `issue-changed-meanwhile`: a revocation found one of the rule's issues written meanwhile.
    #[error(
        "An issue this rule settled changed while the revocation was being recorded — a scan or another person wrote it first. Nothing was revoked: try again."
    )]
    IssueChangedMeanwhile,
}

fn done(gesture: AccountGesture) -> &'static str {
    match gesture {
        AccountGesture::Created => "created your account",
        AccountGesture::PasswordReset => "reset the password of your account",
        AccountGesture::RoleChanged => "changed the role of your account",
    }
}

fn done_to(gesture: AccountGesture, account: &str) -> String {
    match gesture {
        AccountGesture::Created => format!("created the account of {account}"),
        AccountGesture::PasswordReset => format!("reset the password of {account}"),
        AccountGesture::RoleChanged => format!("changed the role of {account}"),
    }
}

impl RuleRefusal {
    /// 404 in the words of an absent rule.
    #[must_use]
    pub fn not_found() -> Self {
        Self::NotFound(RULE_NOT_FOUND.to_owned())
    }

    /// 409 [`STATE`]: `sentence`, and the state the rule is in.
    #[must_use]
    pub fn state(sentence: &str, state: &str) -> Self {
        Self::State(format!("{sentence} This one is {state}."))
    }

    /// The problem code a screen translates.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "invalid-request",
            Self::NotFound(_) => "not-found",
            Self::Forbidden(_) => "forbidden",
            Self::State(_) => STATE,
            Self::ChangedMeanwhile => CHANGED_MEANWHILE,
            Self::NotIndependent { .. } | Self::AdministeredTheProposer { .. } => {
                "approver-not-independent"
            }
            Self::IssueChangedMeanwhile => "issue-changed-meanwhile",
        }
    }
}

// ------------------------------------------------------------------ the application

/// What one rule did to one scan's or import's new issues: its count, for the audit entry and the SOC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Application {
    pub rule_id: i64,
    pub identifier: Option<String>,
    /// `not_affected (component_not_present)`.
    pub decision: String,
    pub count: usize,
}

/// Who created the issues a rule settled: a scan, or an import from a declared source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreatedBy<'a> {
    Scan(i64),
    Import(&'a str),
}

impl Application {
    /// The sentence the SOC's `TRIAGE_SETTLED` and the audit entry carry — `StandingRuleApplication.apply`.
    #[must_use]
    pub fn sentence(&self, target: ScanTarget, by: CreatedBy<'_>, at: Instant) -> String {
        let by = match by {
            CreatedBy::Scan(id) => format!("scan {id}"),
            CreatedBy::Import(source) => format!("an import from {source}"),
        };
        format!(
            "Standing triage rule {} settled {} new issue{} as {} on {}, created by {by} at {}; each issue's history records it.",
            self.rule_id,
            self.count,
            if self.count == 1 { "" } else { "s" },
            self.decision,
            target_of(target),
            at.java_string()
        )
    }
}

/// `repository 3`, `container 7`: how the SOC's events name a target.
#[must_use]
pub fn target_of(target: ScanTarget) -> String {
    match target {
        ScanTarget::Repository(id) => format!("repository {}", id.0),
        ScanTarget::Container(id) => format!("container {}", id.0),
    }
}

/// `triage_rule_audit`: the audit entry of a rule's application, queued in the scan's transaction (decision
/// 0033) and written by the relay in the entry's short transaction — written by the sync itself it would
/// hold the audit chain's lock for the whole ingestion; written after the commit, a stop in between would
/// lose it. **One entry per scan and rule**, with the count; no actor — nobody looked at those issues.
pub mod audit_delivery {
    use serde::{Deserialize, Serialize};

    /// The outbox `message_type`. Stored on every row: it must not move.
    pub const TYPE: &str = "triage_rule_audit";

    /// Java's `TriageRuleAuditDelivery.Queued`, as Jackson writes the record.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Queued {
        pub rule_id: i64,
        pub description: String,
    }

    impl Queued {
        /// The entry's description once delivered: a delivery recorded twice carries the same message id,
        /// which tells a duplicate from a second application.
        #[must_use]
        pub fn delivered_description(&self, message_id: &str) -> String {
            format!("{} Delivery {message_id}.", self.description)
        }
    }
}

#[cfg(test)]
mod tests;
