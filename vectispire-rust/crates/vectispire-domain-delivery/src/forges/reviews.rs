//! How changes reach a repository's branch, as its forge says — the change-review readings (decision 0037, lot
//! G3): Java's `ReviewState`, `ReviewBounds`, `ChangeReviewDemand`, and the parts of `GitLabReviewReader` and
//! `GitHubReviewReader` that read a forge's answers. Pure: the answers are parameters; the requests, the pager
//! and the table are the server's and the store's.
//!
//! **Read as Jackson's tree reads them** ([`text`], [`int`], [`boolean`]): a forge's JSON is not ours, and a
//! number where a string was expected — GitLab's user ids — is read for its text, as `JsonNode.asText` does.
//!
//! **What is stored is the evidence** ([`crate::checklists::measurement::ChangeReviewEvidence::json`]): a checklist
//! line names its SHA-256 as its look, so it is written byte for byte as Java's `ObjectNode` writes it — proven by
//! the JVM, `tests/java_parity_change_reviews.rs`.

use crate::checklists::measurement::{
    ChangeReviewEvidence, MergedChange, ReviewHistory, ReviewSettings,
};
use crate::checklists::rule::Rule;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use vectispire_kernel::instant::{Duration, Instant};
use vectispire_kernel::wire_enum;

wire_enum! {
    /// A reading's state, `t_forge_review_reading.state`.
    pub enum ReviewState {
        /// Claimed, never read: the rule has nothing to read yet.
        Pending => "pending",
        /// The forge answered; the evidence says what.
        Read => "read",
        /// The forge would not answer about the project; the reason says why.
        Unreadable => "unreadable",
        /// No connection imported or discovered the repository.
        Unlinked => "unlinked",
    }
}

/// `wanted_branch` for the default branch the forge names: not null, so the unique key holds on every engine.
pub const DEFAULT_BRANCH: &str = "";

/// `t_forge_review_reading.reason`'s width.
pub const REASON_LENGTH: usize = 1_000;

/// Why a reading names no forge — Java's words.
pub const UNLINKED: &str = "no forge connection imported this repository, and no repository a discovery listed has its URL: import it from a forge connection, or run a discovery that lists it";

/// `ReviewBounds`: a reading is one repository's branch — three requests of settings, a page per hundred merged
/// changes, one request per change for its approvals, so `max_changes` bounds the requests too; past it the
/// history is cut short and says so. A turn reads until its own bound; the rest waits for the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReviewBounds {
    /// How old a reading is before it is read again: six hours, so a rule allowing a day is never judged on a
    /// reading the schedule let lapse.
    pub refresh: Duration,
    /// How long an instance holds a reading it claimed: longer than a reading, so it is never read twice at once.
    pub claim: Duration,
    pub reading_duration: Duration,
    pub turn_duration: Duration,
    pub max_readings: usize,
    pub max_changes: usize,
    pub max_rate_limit_wait: Duration,
}

impl Default for ReviewBounds {
    fn default() -> Self {
        Self {
            refresh: Duration::hours(6),
            claim: Duration::minutes(15),
            reading_duration: Duration::minutes(2),
            turn_duration: Duration::minutes(5),
            max_readings: 200,
            max_changes: 500,
            max_rate_limit_wait: Duration::seconds(60),
        }
    }
}

/// One repository and branch a `change_review` line asks about — `ChangeReviewDemand.Wanted`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    pub repository_id: i64,
    /// `None` for the default branch the forge names.
    pub branch: Option<String>,
    /// The widest window any line bound to it asks.
    pub window_days: i64,
}

impl Wanted {
    /// The row's `wanted_branch`.
    #[must_use]
    pub fn stored_branch(&self) -> &str {
        self.branch.as_deref().unwrap_or(DEFAULT_BRANCH)
    }
}

/// The canonical form's writing of the kind — keys sorted, no whitespace — that the store matches bound rules by.
pub const KIND_TOKEN: &str = "%\"kind\":\"change_review\"%";

/// `ChangeReviewDemand.wanted`: each project's `change_review` rules — read back from their canonical form, a row
/// that is not one ignored — spread over the repositories filed in it now, each repository and branch with the
/// widest window asked, by repository then branch.
#[must_use]
pub fn wanted(uses: &[(i64, String)], members: &HashMap<i64, Vec<i64>>) -> Vec<Wanted> {
    let mut by_project: BTreeMap<i64, BTreeMap<Option<String>, i64>> = BTreeMap::new();
    for (project, bound) in uses {
        if let Ok(Rule::ChangeReview {
            branch,
            window_days,
            ..
        }) = Rule::from_canonical(bound)
        {
            let window = by_project
                .entry(*project)
                .or_default()
                .entry(branch)
                .or_insert(window_days);
            *window = (*window).max(window_days);
        }
    }
    let mut by_repository: BTreeMap<i64, BTreeMap<Option<String>, i64>> = BTreeMap::new();
    for (project, branches) in by_project {
        for repository in members.get(&project).into_iter().flatten() {
            for (branch, window) in &branches {
                let widest = by_repository
                    .entry(*repository)
                    .or_default()
                    .entry(branch.clone())
                    .or_insert(*window);
                *widest = (*widest).max(*window);
            }
        }
    }
    let mut wanted: Vec<Wanted> = by_repository
        .into_iter()
        .flat_map(|(repository_id, branches)| {
            branches
                .into_iter()
                .map(move |(branch, window_days)| Wanted {
                    repository_id,
                    branch,
                    window_days,
                })
        })
        .collect();
    wanted.sort_by(|a, b| {
        a.repository_id
            .cmp(&b.repository_id)
            .then_with(|| a.stored_branch().cmp(b.stored_branch()))
    });
    wanted
}

// ------------------------------------------------------------------ Jackson's reading of a forge's tree

/// `node.path(field)`: the member, or nothing.
#[must_use]
pub fn path<'a>(node: Option<&'a Value>, field: &str) -> Option<&'a Value> {
    node?.get(field)
}

/// `JsonNode.asText(default)`: a missing node or `null` is the default; a string its text; a number or a boolean
/// its written form; an object or an array the empty string.
#[must_use]
pub fn text(node: Option<&Value>, default: &str) -> String {
    match node {
        None | Some(Value::Null) => default.to_owned(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(value)) => value.to_string(),
        Some(Value::Array(_) | Value::Object(_)) => String::new(),
    }
}

/// `JsonNode.asText()` with no default: a missing node is the empty string, `null` is `"null"`.
#[must_use]
pub fn plain_text(node: Option<&Value>) -> String {
    match node {
        Some(Value::Null) => "null".to_owned(),
        other => text(other, ""),
    }
}

/// `JsonNode.asInt(default)`: a number truncated, a string parsed (as a decimal when not an integer), a boolean
/// 1 or 0, anything else the default.
#[must_use]
#[expect(clippy::cast_possible_truncation)]
pub fn int(node: Option<&Value>, default: i64) -> i64 {
    match node {
        Some(Value::Number(number)) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|f| f as i64))
            .unwrap_or(default),
        Some(Value::String(text)) => {
            let text = text.trim();
            text.parse::<i64>()
                .ok()
                .or_else(|| text.parse::<f64>().ok().map(|f| f as i64))
                .unwrap_or(default)
        }
        Some(Value::Bool(value)) => i64::from(*value),
        _ => default,
    }
}

/// `JsonNode.asBoolean(default)`: a boolean itself, a number not zero, `"true"`/`"false"` (trimmed), anything
/// else the default.
#[must_use]
pub fn boolean(node: Option<&Value>, default: bool) -> bool {
    match node {
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|n| n != 0.0),
        Some(Value::String(text)) => match text.trim() {
            "true" => true,
            "false" => false,
            _ => default,
        },
        _ => default,
    }
}

/// A non-blank string member, else nothing — the GitHub reader's `text`.
#[must_use]
pub fn non_blank(node: Option<&Value>, field: &str) -> Option<String> {
    match path(node, field) {
        Some(Value::String(text)) if !vectispire_kernel::text::java_strip(text).is_empty() => {
            Some(text.clone())
        }
        _ => None,
    }
}

/// `ReviewReader.instant`: a string read as an offset date-time, else nothing.
#[must_use]
pub fn instant(node: Option<&Value>) -> Option<Instant> {
    match node {
        Some(Value::String(text)) => Instant::parse(text).ok(),
        _ => None,
    }
}

/// The elements of a list the forge answered; none for anything else.
#[must_use]
pub fn elements(node: Option<&Value>) -> &[Value] {
    match node {
        Some(Value::Array(values)) => values,
        _ => &[],
    }
}

/// `ReviewReader.approvals`: `1 approval`, `2 approvals`.
#[must_use]
pub fn approvals(count: i64) -> String {
    format!(
        "{count} {}",
        if count == 1 { "approval" } else { "approvals" }
    )
}

// ------------------------------------------------------------------ GitLab

/// GitLab's "No one" in a protected branch's access levels.
const NO_ONE: i64 = 0;

/// GitLab's protected-branch wildcard: `*` any run of characters, every other character itself, case included.
///
/// **Matched by hand, not by a regular expression**: both strings are the forge's, and a backtracking pattern
/// (`*a*a…`) against a long near match ran for tens of seconds inside the maintenance turn. This walk backtracks to
/// the last star only — at most the pattern's length times the branch's.
#[must_use]
pub fn wildcard(pattern: &str, branch: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let branch: Vec<char> = branch.chars().collect();
    let (mut b, mut p) = (0, 0);
    let mut star: Option<usize> = None;
    let mut resume = 0;
    while b < branch.len() {
        if p < pattern.len() && pattern[p] != '*' && pattern[p] == branch[b] {
            p += 1;
            b += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            p += 1;
            resume = b;
        } else if let Some(at) = star {
            p = at + 1;
            resume += 1;
            b = resume;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

/// Whether an approval rule binds the branch: a regular or any-approver rule (code owners and report rules bind
/// only some changes) naming no branch binds them all; one naming "all protected branches" binds a protected one;
/// one naming branches binds those, a wildcard as GitLab writes it.
#[must_use]
pub fn applies(rule: &Value, branch: &str, protected: bool) -> bool {
    let kind = text(rule.get("rule_type"), "regular");
    if kind != "regular" && kind != "any_approver" {
        return false;
    }
    if boolean(rule.get("applies_to_all_protected_branches"), false) {
        return protected;
    }
    let Some(Value::Array(branches)) = rule.get("protected_branches") else {
        return true;
    };
    if branches.is_empty() {
        return true;
    }
    branches
        .iter()
        .any(|named| wildcard(&text(named.get("name"), ""), branch))
}

/// "No one" in every push level, and no user, group or deploy key let through by name.
#[must_use]
pub fn push_refused(protection: Option<&Value>) -> bool {
    let Some(Value::Array(levels)) = path(protection, "push_access_levels") else {
        return false;
    };
    let stated = |level: &Value, field: &str| level.get(field).is_some_and(|v| !v.is_null());
    levels.iter().all(|level| {
        int(level.get("access_level"), -1) == NO_ONE
            && !stated(level, "user_id")
            && !stated(level, "group_id")
            && !stated(level, "deploy_key_id")
    })
}

/// GitLab's settings, once the three answers are in: the largest approvals an applicable rule requires, the
/// author's own approval refused, a push straight to the branch refused, in one sentence.
#[must_use]
pub fn gitlab_settings(
    branch: &str,
    author_prevented: bool,
    push: &GitlabPush,
    rules: &[Value],
) -> ReviewSettings {
    let required = rules
        .iter()
        .filter(|rule| applies(rule, branch, push.protected))
        .map(|rule| int(rule.get("approvals_required"), 0))
        .fold(0, i64::max);
    ReviewSettings {
        required_approvals: required,
        author_approval_prevented: author_prevented,
        direct_push_refused: push.refused,
        described: format!(
            "GitLab approval rules require {} on {branch}, {}, {}",
            approvals(required),
            if author_prevented {
                "author approval prevented"
            } else {
                "author approval allowed"
            },
            push.said
        ),
    }
}

/// What GitLab said of the branch's protection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitlabPush {
    pub protected: bool,
    pub refused: bool,
    pub said: String,
}

impl GitlabPush {
    /// From the protection's status and answer; `None` for a 401, which is the token's.
    #[must_use]
    pub fn of(status: u16, body: Option<&Value>) -> Option<Self> {
        Some(match status {
            200 => {
                let refused = push_refused(body);
                Self {
                    protected: true,
                    refused,
                    said: if refused {
                        "direct push refused"
                    } else {
                        "direct push allowed"
                    }
                    .to_owned(),
                }
            }
            401 => return None,
            404 => Self {
                protected: false,
                refused: false,
                said: "branch not protected".to_owned(),
            },
            other => Self {
                protected: false,
                refused: false,
                said: format!("protection not readable (HTTP {other})"),
            },
        })
    }
}

/// A merge request's approvals: the distinct people other than its author whose approval stands, and whether the
/// author approved their own — counted nowhere, named in the evidence.
#[must_use]
pub fn gitlab_approvals(approvals: Option<&Value>, author: &str) -> (i64, bool) {
    let mut peers = std::collections::HashSet::new();
    let mut author_approved = false;
    for approval in elements(path(approvals, "approved_by")) {
        let approver = text(path(approval.get("user"), "id"), "");
        if approver.is_empty() {
            continue;
        }
        if approver == author {
            author_approved = true;
        } else {
            peers.insert(approver);
        }
    }
    (
        i64::try_from(peers.len()).unwrap_or(i64::MAX),
        author_approved,
    )
}

// ------------------------------------------------------------------ GitHub

/// What GitHub's two settings answers said: the rules' requirement (`None` unread), the classic protection's
/// (`None` unread) and whether it binds administrators, and what could not be read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GithubSettings {
    pub from_rules: Option<i64>,
    pub from_protection: Option<i64>,
    pub admins_bound: bool,
    pub unread: Vec<String>,
}

/// Why neither branch-rule nor branch-protection settings could be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct UnreadableReviews(pub String);

impl GithubSettings {
    /// The rules of the branch: the largest review count a `pull_request` rule requires.
    #[must_use]
    pub fn rules_required(rules: Option<&Value>) -> i64 {
        elements(rules)
            .iter()
            .filter(|rule| non_blank(Some(rule), "type").as_deref() == Some("pull_request"))
            .map(|rule| {
                int(
                    path(rule.get("parameters"), "required_approving_review_count"),
                    0,
                )
            })
            .fold(0, i64::max)
    }

    /// The settings as evidence, or why none could be read. A protection that exempts administrators is not a
    /// proof — they may merge without the review — and GitHub never lets an author approve their own.
    /// # Errors
    /// Why neither source could be read, the reasons joined.
    pub fn evidence(&self, branch: &str) -> Result<ReviewSettings, UnreadableReviews> {
        if self.from_rules.is_none() && self.from_protection.is_none() {
            return Err(UnreadableReviews(self.unread.join("; ")));
        }
        let protection = if self.admins_bound {
            self.from_protection
        } else {
            None
        };
        let required = self
            .from_rules
            .into_iter()
            .chain(protection)
            .fold(0, i64::max);
        let mut said = Vec::new();
        if let Some(rules) = self.from_rules {
            said.push(format!("rulesets require {}", approvals(rules)));
        }
        if let Some(protection) = self.from_protection {
            said.push(format!(
                "branch protection requires {}{}",
                approvals(protection),
                if protection > 0 && !self.admins_bound {
                    ", administrators exempt"
                } else {
                    ""
                }
            ));
        }
        said.extend(self.unread.iter().cloned());
        Ok(ReviewSettings {
            required_approvals: required,
            author_approval_prevented: true,
            direct_push_refused: required > 0,
            described: format!(
                "{} on {branch}, author approval prevented by GitHub",
                said.join(", ")
            ),
        })
    }
}

/// A pull request's reviews, a reviewer's latest decision standing (an approval dismissed, or followed by a
/// request for changes, is not one; a comment decides nothing): the approving peers, and whether the author
/// approved their own.
#[must_use]
pub fn github_decisions(reviews: &[Value], author: &str) -> (i64, bool) {
    let mut decided: HashMap<String, String> = HashMap::new();
    for review in reviews {
        let state = non_blank(Some(review), "state");
        let reviewer = text(path(review.get("user"), "id"), "");
        let Some(state) = state.filter(|_| !reviewer.is_empty()) else {
            continue;
        };
        if matches!(
            state.as_str(),
            "APPROVED" | "CHANGES_REQUESTED" | "DISMISSED"
        ) {
            decided.insert(reviewer, state);
        }
    }
    let mut peers = 0;
    let mut author_approved = false;
    for (reviewer, state) in decided {
        if state != "APPROVED" {
            continue;
        }
        if reviewer == author {
            author_approved = true;
        } else {
            peers += 1;
        }
    }
    (peers, author_approved)
}

/// The history as the evidence keeps it: newest first.
#[must_use]
pub fn history(complete: bool, mut changes: Vec<MergedChange>) -> ReviewHistory {
    // Stable, as Java's `List.sort`: two changes merged in one instant keep the forge's order.
    changes.sort_by_key(|change| std::cmp::Reverse(change.merged_at));
    ReviewHistory { complete, changes }
}

/// The evidence a read forge gave, each source read or saying why not.
#[must_use]
pub fn evidence(
    forge: &str,
    project: &str,
    branch: &str,
    window_days: i64,
    settings: Result<ReviewSettings, String>,
    history: Result<ReviewHistory, String>,
) -> ChangeReviewEvidence {
    let (settings, settings_unread) = match settings {
        Ok(read) => (Some(read), None),
        Err(why) => (None, Some(why)),
    };
    let (history, history_unread) = match history {
        Ok(read) => (Some(read), None),
        Err(why) => (None, Some(why)),
    };
    ChangeReviewEvidence {
        forge: forge.to_owned(),
        project: project.to_owned(),
        branch: branch.to_owned(),
        window_days,
        settings,
        settings_unread,
        history,
        history_unread,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_protected_branch_wildcard_is_a_star_for_any_run_and_everything_else_itself() {
        // Java's ReviewReadersTest.wildcardMeaning, case by case.
        assert!(wildcard("release/*", "release/2026"));
        assert!(wildcard("release/*", "release/"));
        assert!(wildcard("*-stable", "16-4-stable"));
        assert!(wildcard("*", "main"));
        assert!(wildcard("main", "main"));
        assert!(!wildcard("main", "mainline"), "no star: the whole name");
        assert!(!wildcard("Release/*", "release/2026"), "case counts");
        assert!(!wildcard("release.*", "releaseX1"), "a dot is a dot");
        assert!(wildcard("r*e*e", "release"));
        assert!(wildcard("", ""));
        assert!(!wildcard("", "x"));
    }

    #[test]
    fn a_hostile_wildcard_is_matched_in_linear_time() {
        let hostile = "*a".repeat(30) + "*b";
        let branch = "a".repeat(250);
        let started = std::time::Instant::now();
        assert!(!wildcard(&hostile, &branch));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn a_rule_binds_the_branch_by_its_type_and_the_branches_it_names() {
        // ReviewReadersTest.premium's rules: 1 for every branch, 3 for release/*, 2 for the protected ones, 5 for code
        // owners — on a protected main, 2.
        let rules = json!([
            {"rule_type": "any_approver", "approvals_required": 1, "protected_branches": [], "applies_to_all_protected_branches": false},
            {"rule_type": "regular", "approvals_required": 3, "protected_branches": [{"name": "release/*"}], "applies_to_all_protected_branches": false},
            {"rule_type": "regular", "approvals_required": 2, "protected_branches": [], "applies_to_all_protected_branches": true},
            {"rule_type": "code_owner", "approvals_required": 5}
        ]);
        let rules = rules.as_array().expect("rules");
        let protected = GitlabPush::of(
            200,
            Some(&json!({"push_access_levels": [{"access_level": 0, "user_id": null, "group_id": null, "deploy_key_id": null}]})),
        )
        .expect("read");
        let settings = gitlab_settings("main", true, &protected, rules);
        assert_eq!(settings.required_approvals, 2);
        assert!(settings.proves(2));
        assert_eq!(
            settings.described,
            "GitLab approval rules require 2 approvals on main, author approval prevented, direct push refused"
        );
        assert_eq!(
            gitlab_settings(
                "release/2026",
                false,
                &GitlabPush::of(404, None).expect("read"),
                rules
            )
            .described,
            "GitLab approval rules require 3 approvals on release/2026, author approval allowed, branch not protected"
        );
        assert!(GitlabPush::of(401, None).is_none());
        assert_eq!(
            GitlabPush::of(403, None).expect("read").said,
            "protection not readable (HTTP 403)"
        );
    }

    #[test]
    fn a_push_level_letting_anybody_through_by_name_refuses_nothing() {
        let level = |extra: Value| {
            let mut level = json!({"access_level": 0});
            if let (Some(level), Some(extra)) = (level.as_object_mut(), extra.as_object()) {
                level.extend(extra.clone());
            }
            json!({"push_access_levels": [level]})
        };
        assert!(push_refused(Some(&level(json!({"user_id": null})))));
        assert!(!push_refused(Some(&level(json!({"user_id": 4})))));
        assert!(!push_refused(Some(&level(json!({"deploy_key_id": 9})))));
        assert!(!push_refused(Some(
            &json!({"push_access_levels": [{"access_level": 30}]})
        )));
        assert!(!push_refused(Some(&json!({}))));
        assert!(
            push_refused(Some(&json!({"push_access_levels": []}))),
            "Java's loop over none"
        );
    }

    #[test]
    fn approvals_count_distinct_peers_and_name_the_author_s_own() {
        let answer = json!({"approved_by": [{"user": {"id": 8}}, {"user": {"id": 8}}, {"user": {"id": 7}}, {"user": {}}, {"user": {"id": "9"}}]});
        assert_eq!(gitlab_approvals(Some(&answer), "7"), (2, true));
        let reviews = json!([
            {"user": {"id": 8}, "state": "COMMENTED"},
            {"user": {"id": 8}, "state": "APPROVED"},
            {"user": {"id": 9}, "state": "APPROVED"},
            {"user": {"id": 9}, "state": "DISMISSED"},
            {"user": {"id": 7}, "state": "APPROVED"}
        ]);
        assert_eq!(
            github_decisions(reviews.as_array().expect("reviews"), "7"),
            (1, true)
        );
    }

    #[test]
    fn github_settings_count_the_protection_only_when_it_binds_administrators() {
        let rules = json!([{"type": "deletion"}, {"type": "pull_request", "parameters": {"required_approving_review_count": 1}}]);
        let read = GithubSettings {
            from_rules: Some(GithubSettings::rules_required(Some(&rules))),
            from_protection: Some(2),
            admins_bound: false,
            unread: Vec::new(),
        };
        let settings = read.evidence("main").expect("read");
        assert_eq!(settings.required_approvals, 1);
        assert_eq!(
            settings.described,
            "rulesets require 1 approval, branch protection requires 2 approvals, administrators exempt on main, author approval prevented by GitHub"
        );
        let none = GithubSettings {
            unread: vec![
                "the rules of the branch not readable (HTTP 403)".into(),
                "the branch protection not readable (HTTP 403): it needs Administration: read"
                    .into(),
            ],
            ..GithubSettings::default()
        };
        assert_eq!(
            none.evidence("main"),
            Err(UnreadableReviews("the rules of the branch not readable (HTTP 403); the branch protection not readable (HTTP 403): it needs Administration: read".into()))
        );
    }

    #[test]
    fn a_forge_s_tree_is_read_as_jackson_reads_it() {
        assert_eq!(text(Some(&json!(7)), ""), "7");
        assert_eq!(text(Some(&json!(null)), "regular"), "regular");
        assert_eq!(text(None, "regular"), "regular");
        assert_eq!(plain_text(Some(&json!(null))), "null");
        assert_eq!(plain_text(None), "");
        assert_eq!(int(Some(&json!("3")), 0), 3);
        assert_eq!(int(Some(&json!(2.9)), 0), 2);
        assert_eq!(int(Some(&json!(true)), 0), 1);
        assert_eq!(int(Some(&json!("x")), 4), 4);
        assert!(boolean(Some(&json!(" true ")), false));
        assert!(boolean(Some(&json!(1)), false));
        assert!(!boolean(Some(&json!("yes")), false));
        assert_eq!(
            instant(Some(&json!("2026-09-20T12:00:00.000+02:00"))),
            Instant::utc(2026, 9, 20, 10, 0, 0)
        );
        assert_eq!(instant(Some(&json!(12))), None);
    }

    #[test]
    fn the_demand_spreads_each_project_s_rules_over_its_repositories_with_the_widest_window() {
        let rule = |window: i64, branch: Option<&str>| {
            let branch = branch.map_or_else(String::new, |b| format!("\"branch\":\"{b}\","));
            format!(
                "{{{branch}\"kind\":\"change_review\",\"maxAgeDays\":1,\"minimumApprovals\":1,\"minimumRatio\":1,\"windowDays\":{window}}}"
            )
        };
        let uses = vec![
            (1, rule(30, None)),
            (1, rule(90, None)),
            (1, rule(7, Some("release"))),
            (2, rule(60, None)),
            (3, "{\"kind\":\"change_review\"".to_owned()),
        ];
        let members = HashMap::from([(1, vec![11, 12]), (2, vec![12]), (3, vec![13])]);
        let wanted = wanted(&uses, &members);
        let flat: Vec<(i64, Option<&str>, i64)> = wanted
            .iter()
            .map(|w| (w.repository_id, w.branch.as_deref(), w.window_days))
            .collect();
        assert_eq!(
            flat,
            vec![
                (11, None, 90),
                (11, Some("release"), 7),
                (12, None, 90),
                (12, Some("release"), 7)
            ]
        );
    }
}
