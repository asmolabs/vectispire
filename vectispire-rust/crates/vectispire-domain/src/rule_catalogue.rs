//! The upstream rule catalogue — Java's `RuleCatalogue` and the filters of `e1df7550e` — and the same
//! filters applied to an uploaded set.
//!
//! **Vectispire never redistributes these rules** (decision 0006): the operator instructs Vectispire to fetch,
//! the rules travel from their author to the operator's own installation, and nothing containing them is
//! shipped. Which is why the upstream is a constant here rather than a field somebody can point anywhere.
//!
//! **The acceptance is bound to a licence, not to a checkbox**: the preview answers the licence's SHA-256,
//! the import carries it back and is refused unless the archive fetched at that moment carries the same text.
//!
//! **The audit and low-confidence rules are left out by default**, which is the rules' own word for them: an
//! `audit` rule points at a construct to review, not a flaw it has confirmed, and `LOW` is its author saying
//! the match is often wrong — 1,059 of the catalogue's 2,007 rules at `f1d2b562b414`, and what an auditor
//! reading the findings called noise. Filtered **per rule** ([`rules`]); a rule declaring neither is kept.
//! Rust applies the same default to an **uploaded** set, which Java does not: the uploaded set is very often
//! a copy of this catalogue, and its noise is the same noise (see `ARCHITECTURE.md`, "Differences with Java").

pub mod archive;
pub mod rules;

use crate::rule_set::{InvalidRuleSet, UploadedFile};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

/// The fork taken before the relicensing, and the only upstream this fetches.
pub const UPSTREAM: &str = "opengrep/opengrep-rules";

/// LGPL-2.1 **plus a Commons Clause**, which is why acceptance is explicit: the clause takes whoever adopts
/// these rules out of open source in the OSI sense, a decision for the operator to make knowingly.
pub const LICENCE: &str = "LGPL-2.1 with Commons Clause";

/// Refused however it is reached: relicensed under terms that forbid distributing the rules at all.
pub const FORBIDDEN: &[&str] = &["semgrep/semgrep-rules"];

/// The upstream's ports of gitleaks' rules, left out unless asked for: they look for what the secrets step
/// already looks for, and the same leaked key would become a `secret` issue and a `sast` twin that outlives
/// the secret's triage.
pub const GITLEAKS_PORTS: &str = "generic/secrets/gitleaks/";

/// Where [`GITLEAKS_COVERED_SECURITY_RULES`] sit, beside the rules of that directory that stay.
pub const SECURITY_SECRETS: &str = "generic/secrets/security/";

/// The files of [`SECURITY_SECRETS`] a default rule of gitleaks (v8.30.1, the image the secrets step pins)
/// already covers, left out with [`GITLEAKS_PORTS`]. File stems: a file renamed upstream comes back in rather
/// than vanishing, the safe way for this list to be wrong. Java's list, in Java's order.
pub const GITLEAKS_COVERED_SECURITY_RULES: &[&str] = &[
    "detected-artifactory-token",
    "detected-aws-access-key-id-value",
    "detected-facebook-access-token",
    "detected-facebook-oauth",
    "detected-generic-api-key",
    "detected-generic-secret",
    "detected-github-token",
    "detected-google-api-key",
    "detected-google-cloud-api-key",
    "detected-heroku-api-key",
    "detected-jwt-token",
    "detected-mailchimp-api-key",
    "detected-mailgun-api-key",
    "detected-pgp-private-key-block",
    "detected-picatic-api-key",
    "detected-private-key",
    "detected-sendgrid-api-key",
    "detected-slack-token",
    "detected-slack-webhook",
    "detected-snyk-api-key",
    "detected-sonarqube-docs-api-key",
    "detected-square-access-token",
    "detected-stripe-api-key",
    "detected-stripe-restricted-api-key",
    "detected-telegram-bot-api-key",
    "detected-twilio-api-key",
    "google-maps-apikeyleak",
];

/// Directories that are not a language, and would otherwise be offered as one. Listed rather than guessed:
/// offering one too many is a smaller mistake than silently hiding a language somebody needs.
const NOT_A_LANGUAGE: &[&str] = &[
    ".github",
    ".pre-commit-hooks",
    "stats",
    "scripts",
    "docs",
    "template",
    "libsonnet",
];

/// Java's `\s`, spelt out: Rust's would take Unicode's spaces too.
const SPACE: &str = r"[\t\n\x0B\x0C\r ]";

/// What makes a YAML file a rule file: a top-level `rules:`…
static DECLARES_RULES: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?m)^rules:"));
/// …and a rule id, mandatory in Semgrep's schema and absent from a Kubernetes `ClusterRole`'s `rules:`.
static DECLARES_A_RULE_ID: LazyLock<Regex> = LazyLock::new(|| {
    pattern(&format!(
        r"(?m)^{SPACE}*-?{SPACE}*id:{SPACE}*[^\t\n\x0B\x0C\r ]"
    ))
});

fn pattern(text: &str) -> Regex {
    Regex::new(text).unwrap_or_else(|e| unreachable!("a constant pattern compiles: {e}"))
}

/// A file of the archive, its top-level directory stripped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub content: String,
}

/// A fetch that did not produce a catalogue — Java's `FetchFailureException`. Always carries why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct FetchFailure(pub String);

/// What the archive holds, grouped the way the operator chooses from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contents {
    /// How many rule files each top-level directory holds, by name.
    pub languages: BTreeMap<String, i32>,
    /// How many rule files place a finding in each OWASP category — what makes "out of reach" checkable
    /// before the import rather than after it.
    pub categories: BTreeMap<String, i32>,
    /// The text **as fetched**, never a copy kept here: a licence can change between commits.
    pub licence: String,
    pub entries: Vec<Entry>,
    /// How many of the languages' rule files duplicate the secrets step.
    pub gitleaks_duplicates: i32,
    /// By language, how many **rules** — not files — declare `subcategory: audit`; the gitleaks duplicates
    /// are not counted (the default leaves them out whole, an opt-in brings them in whole).
    pub audit_rules: BTreeMap<String, i32>,
    /// By language, how many rules declare `confidence: LOW`. A rule both audit and low counts in both.
    pub low_confidence_rules: BTreeMap<String, i32>,
}

/// What an import leaves out, and what the operator asked to bring back. The defaults leave out all three.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Filters {
    /// Brings [`GITLEAKS_PORTS`] and [`GITLEAKS_COVERED_SECURITY_RULES`] in **whole**, exempt from the two
    /// filters below: every one of those ports declares `confidence: LOW`, so the confidence filter would
    /// otherwise cancel the opt-in without saying so.
    pub include_gitleaks_duplicates: bool,
    pub include_audit_rules: bool,
    pub include_low_confidence_rules: bool,
}

impl Filters {
    /// Whether a rule passes the audit and confidence filters.
    #[must_use]
    pub fn keeps(&self, rule: &rules::Rule) -> bool {
        (self.include_audit_rules || !rule.is_audit())
            && (self.include_low_confidence_rules || !rule.is_low_confidence())
    }
}

/// Forty lowercase hexadecimal characters: a commit, not an abbreviation — a short SHA is ambiguous by
/// construction, and a provenance record is the one place an ambiguity costs.
#[must_use]
pub fn is_commit(commit: &str) -> bool {
    commit.len() == 40
        && commit
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `RuleCatalogue.requireCommit`: the commit the caller read, trimmed and lower-cased for the check only.
///
/// # Errors
/// Anything that is not a full commit SHA, in Java's words (`null` for an absent one).
pub fn require_commit(commit: Option<&str>) -> Result<&str, InvalidRuleSet> {
    match commit {
        Some(commit) if is_commit(&commit.trim_matches(|c: char| c <= ' ').to_lowercase()) => {
            Ok(commit)
        }
        other => Err(InvalidRuleSet(format!(
            "A full 40-character commit SHA is required, not \"{}\".",
            other.unwrap_or("null")
        ))),
    }
}

/// `RuleCatalogue.requireAllowed`.
///
/// # Errors
/// A repository whose licence forbids distributing its rules.
pub fn require_allowed(repository: &str) -> Result<(), InvalidRuleSet> {
    if FORBIDDEN.contains(&repository) {
        return Err(InvalidRuleSet(format!(
            "{repository} is licensed under terms that forbid distributing its rules. Vectispire will not fetch it on anybody's behalf."
        )));
    }
    Ok(())
}

/// The licence at the root of the archive. **Absence is a refusal, not a default**: rules with no licence in
/// front of them are rules nobody agreed to.
///
/// # Errors
/// No `LICENSE*` file at the root.
pub fn licence_of(entries: &[Entry]) -> Result<String, FetchFailure> {
    entries
        .iter()
        .find(|entry| !entry.path.contains('/') && entry.path.to_lowercase().starts_with("license"))
        .map(|entry| entry.content.clone())
        .ok_or_else(|| {
            FetchFailure(format!(
                "No LICENSE file at the root of {UPSTREAM} at this tag. Refusing to offer rules whose terms cannot be shown."
            ))
        })
}

/// What the acceptance is bound to: the licence's SHA-256, lowercase hexadecimal.
#[must_use]
pub fn licence_sha256(licence: &str) -> String {
    vectispire_kernel::digest::sha256_hex(licence.as_bytes())
}

/// `RuleCatalogue.describe`: the counts the preview shows.
#[must_use]
pub fn describe(entries: Vec<Entry>, licence: String) -> Contents {
    let mut languages = BTreeMap::new();
    let mut categories = BTreeMap::new();
    let mut audit = BTreeMap::new();
    let mut low = BTreeMap::new();
    let mut gitleaks_duplicates = 0;
    for entry in entries.iter().filter(|e| is_rule(e)) {
        let duplicate = is_gitleaks_duplicate(entry);
        if duplicate {
            gitleaks_duplicates += 1;
        }
        if let Some(language) = top_level_of(&entry.path) {
            *languages.entry(language.clone()).or_insert(0) += 1;
            if !duplicate {
                for rule in rules::rules_of(&entry.content).unwrap_or_default() {
                    if rule.is_audit() {
                        *audit.entry(language.clone()).or_insert(0) += 1;
                    }
                    if rule.is_low_confidence() {
                        *low.entry(language.clone()).or_insert(0) += 1;
                    }
                }
            }
        }
        // Placed as a finding of the rule would be — its 2021 category, or its CWE's — so the preview counts
        // the categories the grid will.
        for category in crate::owasp_tag::placed_in(&entry.content) {
            *categories.entry(category).or_insert(0) += 1;
        }
    }
    Contents {
        languages,
        categories,
        licence,
        entries,
        gitleaks_duplicates,
        audit_rules: audit,
        low_confidence_rules: low,
    }
}

/// `RuleCatalogue.select`: the chosen languages' rule files, each holding only the rules the filters keep,
/// as an upload. **The upstream path is the file's name**: recorded with the set, so a finding's rule can be
/// traced to the file it came from.
///
/// # Errors
/// No language, a language the archive does not hold, or nothing left once the filters ran.
pub fn select(
    contents: &Contents,
    languages: &BTreeSet<String>,
    filters: Filters,
) -> Result<Vec<UploadedFile>, InvalidRuleSet> {
    if languages.is_empty() {
        return Err(InvalidRuleSet(
            "Choose at least one language: a rule set with no rules resolves the backlog."
                .to_owned(),
        ));
    }
    let unknown: Vec<&str> = languages
        .iter()
        .filter(|language| !contents.languages.contains_key(*language))
        .map(String::as_str)
        .collect();
    if !unknown.is_empty() {
        return Err(InvalidRuleSet(format!(
            "No such language in this tag: {}.",
            unknown.join(", ")
        )));
    }
    let mut chosen: Vec<&Entry> = contents
        .entries
        .iter()
        .filter(|e| is_rule(e))
        .filter(|e| top_level_of(&e.path).is_some_and(|l| languages.contains(&l)))
        .filter(|e| filters.include_gitleaks_duplicates || !is_gitleaks_duplicate(e))
        .collect();
    chosen.sort_by(|a, b| a.path.cmp(&b.path));
    let selected: Vec<UploadedFile> = chosen
        .into_iter()
        .filter_map(|entry| {
            let content = if is_gitleaks_duplicate(entry) {
                Some(entry.content.clone())
            } else {
                rules::keep(&entry.content, |rule| filters.keeps(rule))
            };
            content.map(|content| UploadedFile {
                name: Some(entry.path.clone()),
                content: Some(content),
            })
        })
        .collect();
    // Said here, in these words: a language holding nothing but those rules would otherwise reach the store
    // as "No file was uploaded", which names the wrong gesture.
    if selected.is_empty() {
        return Err(InvalidRuleSet(
            "These languages hold no rule once the rules that duplicate gitleaks, the audit rules and the low-confidence rules are left out. Choose another language, or include the gitleaks duplicates, the audit rules or the low-confidence rules.".to_owned(),
        ));
    }
    Ok(selected)
}

/// Whether the chosen languages hold any rule that duplicates gitleaks — what the default left out.
#[must_use]
pub fn reaches_gitleaks_duplicates(contents: &Contents, languages: &BTreeSet<String>) -> bool {
    contents.entries.iter().any(|e| {
        is_rule(e)
            && is_gitleaks_duplicate(e)
            && top_level_of(&e.path).is_some_and(|l| languages.contains(&l))
    })
}

/// How many rules of the chosen languages declare `subcategory: audit`.
#[must_use]
pub fn audit_rules_in(contents: &Contents, languages: &BTreeSet<String>) -> i32 {
    languages
        .iter()
        .map(|l| contents.audit_rules.get(l).copied().unwrap_or(0))
        .sum()
}

/// How many rules of the chosen languages declare `confidence: LOW`.
#[must_use]
pub fn low_confidence_rules_in(contents: &Contents, languages: &BTreeSet<String>) -> i32 {
    languages
        .iter()
        .map(|l| contents.low_confidence_rules.get(l).copied().unwrap_or(0))
        .sum()
}

/// `RuleCatalogue.nameFor`: the short commit, the languages, and each exception to the defaults the set
/// holds — so a set carrying the audit or low-confidence rules says so where an operator chooses what to
/// activate.
#[must_use]
pub fn name_for(
    commit: &str,
    languages: &BTreeSet<String>,
    holds_gitleaks_duplicates: bool,
    holds_audit_rules: bool,
    holds_low_confidence_rules: bool,
) -> String {
    let short = commit.get(..12).unwrap_or(commit);
    let joined = languages
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    let held: Vec<&str> = [
        (holds_gitleaks_duplicates, "gitleaks duplicates"),
        (holds_audit_rules, "audit rules"),
        (holds_low_confidence_rules, "low-confidence rules"),
    ]
    .into_iter()
    .filter_map(|(holds, what)| holds.then_some(what))
    .collect();
    let marks = if held.is_empty() {
        String::new()
    } else {
        format!(" with {}", held.join(", "))
    };
    format!("{UPSTREAM}@{short} ({joined}){marks}")
}

/// The audit and confidence filters applied to an upload: what remains, and what the rules declared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilteredUpload {
    pub files: Vec<UploadedFile>,
    /// The rules declaring `subcategory: audit`, left out or kept on request.
    pub audit_rules: i32,
    /// The rules declaring `confidence: LOW`, left out or kept on request.
    pub low_confidence_rules: i32,
}

/// An uploaded set, filtered as an import is: each file written back with the rules that pass, a file left
/// with none dropped, a file that cannot be cut kept whole. Rust's, not Java's — see the module.
///
/// # Errors
/// Every file emptied by the filters: the operator is told which option keeps them.
pub fn filter_upload(
    files: &[UploadedFile],
    filters: Filters,
) -> Result<FilteredUpload, InvalidRuleSet> {
    let mut audit_rules = 0;
    let mut low_confidence_rules = 0;
    let mut kept = Vec::with_capacity(files.len());
    for file in files {
        let content = file.content.as_deref().unwrap_or_default();
        for rule in rules::rules_of(content).unwrap_or_default() {
            audit_rules += i32::from(rule.is_audit());
            low_confidence_rules += i32::from(rule.is_low_confidence());
        }
        if let Some(content) = rules::keep(content, |rule| filters.keeps(rule)) {
            kept.push(UploadedFile {
                name: file.name.clone(),
                content: file.content.as_ref().map(|_| content),
            });
        }
    }
    if kept.is_empty() && !files.is_empty() {
        return Err(InvalidRuleSet(
            "These files hold no rule once the audit rules and the low-confidence rules are left out. Upload others, or keep the audit rules or the low-confidence rules.".to_owned(),
        ));
    }
    Ok(FilteredUpload {
        files: kept,
        audit_rules,
        low_confidence_rules,
    })
}

/// What a filter did, for an audit entry: `""` when the rules hold none of its rules.
#[must_use]
pub fn filter_sentence(count: i32, included: bool, what: &str) -> String {
    match (count, included) {
        (0, _) => String::new(),
        (n, true) => format!(" {n} {what} included on request."),
        (n, false) => format!(" {n} {what} left out."),
    }
}

/// `RuleCatalogue.isRule`: a YAML file that is not a test fixture, declaring rules with an id.
fn is_rule(entry: &Entry) -> bool {
    let path = entry.path.to_lowercase();
    (path.ends_with(".yaml") || path.ends_with(".yml"))
        && !(path.ends_with(".test.yaml") || path.ends_with(".test.yml"))
        && DECLARES_RULES.is_match(&entry.content)
        && DECLARES_A_RULE_ID.is_match(&entry.content)
}

/// Compared in lower case like the language, so a capitalised directory is not a way past it.
fn is_gitleaks_duplicate(entry: &Entry) -> bool {
    let path = entry.path.to_lowercase();
    path.starts_with(GITLEAKS_PORTS)
        || path
            .strip_prefix(SECURITY_SECRETS)
            .and_then(|file| {
                file.strip_suffix(".yaml")
                    .or_else(|| file.strip_suffix(".yml"))
            })
            .is_some_and(|stem| GITLEAKS_COVERED_SECURITY_RULES.contains(&stem))
}

fn top_level_of(path: &str) -> Option<String> {
    let (first, _) = path
        .split_once('/')
        .filter(|(first, _)| !first.is_empty())?;
    let first = first.to_lowercase();
    (!NOT_A_LANGUAGE.contains(&first.as_str())).then_some(first)
}

/// The preview's answer — `GET /api/v1/rule-sets/catalogue`, Java's `CataloguePreview` with the counts of
/// `e1df7550e`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CataloguePreview {
    pub upstream: String,
    /// The commit the archive was cut from: the import is refused unless it is still the upstream's head.
    pub commit: String,
    pub licence_name: String,
    /// The licence at this commit, in full: a summary of a licence is an opinion about a licence.
    pub licence: String,
    /// Echoed back on acceptance, which is what binds the two together. Java's spelling.
    #[serde(rename = "licence_sha256")]
    pub licence_sha256: String,
    /// Rule files by language.
    pub languages: BTreeMap<String, i32>,
    /// Rule files by OWASP category.
    pub categories: BTreeMap<String, i32>,
    /// Rule files that duplicate the secrets step, left out unless `includeGitleaksDuplicates`.
    pub gitleaks_duplicates: i32,
    /// By language, the rules declaring `subcategory: audit`, left out unless `includeAuditRules`.
    pub audit_rules: BTreeMap<String, i32>,
    /// By language, the rules declaring `confidence: LOW`, left out unless `includeLowConfidenceRules`.
    pub low_confidence_rules: BTreeMap<String, i32>,
}

impl CataloguePreview {
    #[must_use]
    pub fn of(commit: &str, contents: &Contents) -> Self {
        Self {
            upstream: UPSTREAM.to_owned(),
            commit: commit.to_owned(),
            licence_name: LICENCE.to_owned(),
            licence: contents.licence.clone(),
            licence_sha256: licence_sha256(&contents.licence),
            languages: contents.languages.clone(),
            categories: contents.categories.clone(),
            gitleaks_duplicates: contents.gitleaks_duplicates,
            audit_rules: contents.audit_rules.clone(),
            low_confidence_rules: contents.low_confidence_rules.clone(),
        }
    }
}

/// The import's request — `POST /api/v1/rule-sets/catalogue`, Java's `CatalogueRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CatalogueRequest {
    /// The commit the preview showed.
    #[serde(default)]
    pub commit: Option<String>,
    #[serde(default)]
    pub languages: Option<Vec<String>>,
    /// The preview's `licence_sha256`: the acceptance of exactly that text.
    #[serde(default, rename = "licence_sha256")]
    pub licence_sha256: Option<String>,
    #[serde(default)]
    pub include_gitleaks_duplicates: Option<bool>,
    #[serde(default)]
    pub include_audit_rules: Option<bool>,
    #[serde(default)]
    pub include_low_confidence_rules: Option<bool>,
}

impl CatalogueRequest {
    /// Absent is `false`: the defaults leave all three out.
    #[must_use]
    pub fn filters(&self) -> Filters {
        Filters {
            include_gitleaks_duplicates: self.include_gitleaks_duplicates == Some(true),
            include_audit_rules: self.include_audit_rules == Some(true),
            include_low_confidence_rules: self.include_low_confidence_rules == Some(true),
        }
    }
}

#[cfg(test)]
mod tests;
