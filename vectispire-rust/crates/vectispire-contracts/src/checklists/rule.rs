//! What a checklist line is measured by — Java's `ChecklistRule` and its parameters (`ToolScope`,
//! `CoverageScope`, `AllowedComponent`, `SeverityThreshold`, `Ratios`), decision 0032 §6.
//!
//! **Parameters, never a sentence**, and no parameter with a product default that decides an outcome:
//! the maximum age is required of every kind, what is not stated is refused.
//!
//! **The canonical form is a data contract.** [`Rule::canonical`] is stored as the item's bound rule and
//! enters its content digest; [`Rule::digest`] is what a measurement names as the rule it applied, and
//! what a sign-off compares with the submission's. Keys sorted, no whitespace, ratios in their one decimal
//! form, lists in a fixed order — Jackson's bytes, proven against the JVM (`parity/Checklists.java`).

use super::Invalid;
use super::maven::MavenVersionRange;
use super::text::clip;
use crate::issue::{FindingType, Severity};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use vectispire_kernel::digest::sha256_hex;
use vectispire_kernel::text::{is_java_whitespace, java_strip};
use vectispire_kernel::wire_enum;

/// A year and a day: evidence older than that is no measurement of the state a release ships in.
pub const MAX_AGE_DAYS: i64 = 366;
pub const MAX_SCOPES: usize = 20;
pub const MAX_COMPONENTS: usize = 50;
pub const MAX_PATTERN: usize = 500;
pub const MAX_SUITE_PATTERNS: usize = 10;
pub const MAX_TESTS: i64 = 10_000_000;
pub const MAX_APPROVALS: i64 = 10;
pub const MAX_BRANCH: usize = 255;
/// A million: a KPI allowing more open issues than that is not a threshold.
pub const MAX_OPEN: i64 = 1_000_000;

wire_enum! {
    /// Named in the contract: the OWASP report's markdown has a `Kind` of its own.
    #[cfg_attr(feature = "schema", schemars(rename = "ChecklistRuleKind"))]
    pub enum Kind {
        DependencyAnalysis => "dependency_analysis",
        FindingsThreshold => "findings_threshold",
        CoverageThreshold => "coverage_threshold",
        TestSuitePassed => "test_suite_passed",
        ComponentVersions => "component_versions",
        ComponentPresent => "component_present",
        ChangeReview => "change_review",
    }
}

wire_enum! {
    pub enum Metric {
        Line => "line",
        Branch => "branch",
    }
}

wire_enum! {
    /// Per repository, each its own ratio; or the project's lines summed, weighted by their size.
    pub enum Aggregation {
        PerRepository => "per_repository",
        ProjectWeighted => "project_weighted",
    }
}

/// `Character.isISOControl`.
fn is_control(c: char) -> bool {
    matches!(c, '\u{0}'..='\u{1F}' | '\u{7F}'..='\u{9F}')
}

/// `named(values, wireName, value, what)`: one of a vocabulary, refused in words naming all of them.
fn named<T: Copy>(
    all: &[T],
    wire: impl Fn(T) -> &'static str,
    value: Option<&str>,
    what: &str,
) -> Result<T, Invalid> {
    let wanted = java_strip(value.unwrap_or("")).to_lowercase();
    all.iter()
        .copied()
        .find(|v| wire(*v) == wanted)
        .ok_or_else(|| {
            let listed: Vec<&str> = all.iter().map(|v| wire(*v)).collect();
            Invalid(format!(
                "A rule's {what} is one of {}{}",
                listed.join(", "),
                if wanted.is_empty() {
                    "; none was given.".to_owned()
                } else {
                    format!("; \"{}\" is not one.", clip(&wanted, 40))
                }
            ))
        })
}

// ------------------------------------------------------------------ ratios

/// A ratio a rule states, in its one written form: in [0, 1], at most four decimals, trailing zeros
/// stripped (`Ratios.require`). Kept as its decimal digits — never a double — so that 3 of 5 against
/// 0.6 says "met", exactly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ratio {
    /// The value × 10^scale.
    unscaled: i64,
    scale: u32,
}

/// The decimal a JSON number's text stands for: `(digits, exponent)`, value = digits × 10^exponent.
fn decimal(text: &str) -> Option<(i128, i32, bool)> {
    let (negative, body) = text
        .strip_prefix('-')
        .map_or((false, text), |rest| (true, rest));
    let (mantissa, exponent) = match body.find(['e', 'E']) {
        Some(at) => (&body[..at], body[at + 1..].parse::<i32>().ok()?),
        None => (body, 0),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) || digits.len() > 30 {
        return None;
    }
    let value: i128 = digits.parse().ok()?;
    let fraction_len = i32::try_from(fraction.len()).ok()?;
    Some((value, exponent - fraction_len, negative))
}

impl Ratio {
    /// The plain text of a number as Java's `BigDecimal.toPlainString` writes it.
    fn plain(value: i128, exponent: i32, negative: bool) -> String {
        let sign = if negative && value != 0 { "-" } else { "" };
        if exponent >= 0 {
            let zeros = "0".repeat(usize::try_from(exponent).unwrap_or(0));
            return format!("{sign}{value}{zeros}");
        }
        let digits = value.to_string();
        let scale = usize::try_from(-exponent).unwrap_or(0);
        if digits.len() > scale {
            let (int, frac) = digits.split_at(digits.len() - scale);
            format!("{sign}{int}.{frac}")
        } else {
            format!("{sign}0.{}{digits}", "0".repeat(scale - digits.len()))
        }
    }

    /// # Errors
    /// [`Invalid`] outside [0, 1] (or 0 where not allowed), or past four decimals.
    pub fn require(
        number: &serde_json::Number,
        what: &str,
        zero_allowed: bool,
    ) -> Result<Self, Invalid> {
        let text = number.to_string();
        let (mut value, mut exponent, negative) =
            decimal(&text).ok_or_else(|| Invalid(format!("{what} is a number — 0.6 for 60 %.")))?;
        let plain = Self::plain(value, exponent, negative);
        // stripTrailingZeros
        while value != 0 && value % 10 == 0 {
            value /= 10;
            exponent += 1;
        }
        if value == 0 {
            exponent = 0;
        }
        let scale = u32::try_from(-exponent.min(0)).unwrap_or(u32::MAX);
        let above_one = value > 0 && {
            // value × 10^exponent > 1
            if exponent >= 0 {
                value > 1 || exponent > 0
            } else {
                let ten = 10_i128.checked_pow(scale).unwrap_or(i128::MAX);
                value > ten
            }
        };
        if (negative && value != 0) || above_one || (!zero_allowed && value == 0) {
            return Err(Invalid(format!(
                "{what} is a ratio {} to 1 — 0.6 for 60 %; {plain} is not.",
                if zero_allowed { "from 0" } else { "above 0" }
            )));
        }
        if scale > 4 {
            return Err(Invalid(format!(
                "{what} has at most 4 decimals; {plain} has more."
            )));
        }
        Ok(Self {
            unscaled: i64::try_from(value).unwrap_or(i64::MAX),
            scale,
        })
    }

    /// `BigDecimal.toString` of the normalised value: `0.6`, `1`, `0.0001`.
    #[must_use]
    pub fn text(&self) -> String {
        Self::plain(
            i128::from(self.unscaled),
            -i32::try_from(self.scale).unwrap_or(0),
            false,
        )
    }

    /// The ratio as a percentage, `movePointRight(2).stripTrailingZeros().toPlainString()`: `60`,
    /// `95.5`, `0.01`.
    #[must_use]
    pub fn percent_text(&self) -> String {
        let (mut value, mut scale) = (
            i128::from(self.unscaled),
            i32::try_from(self.scale).unwrap_or(0) - 2,
        );
        while scale < 0 {
            value *= 10;
            scale += 1;
        }
        while scale > 0 && value % 10 == 0 {
            value /= 10;
            scale -= 1;
        }
        Self::plain(value, -scale, false)
    }

    /// Exactly one.
    #[must_use]
    pub const fn is_one(&self) -> bool {
        self.unscaled == 1 && self.scale == 0
    }

    /// Whether `part` of `whole` is at least this ratio, exactly: part ≥ ratio × whole.
    #[must_use]
    pub fn at_least(&self, part: i64, whole: i64) -> bool {
        let ten = 10_i128.pow(self.scale);
        i128::from(part) * ten >= i128::from(self.unscaled) * i128::from(whole)
    }
}

// ------------------------------------------------------------------ thresholds and scopes

/// What one severity may still hold: at most so many open, at least such a share resolved — one of the
/// two at least.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeverityThreshold {
    pub max_open: Option<i64>,
    pub min_resolved_ratio: Option<Ratio>,
}

impl SeverityThreshold {
    fn new(
        max_open: Option<i64>,
        min_resolved_ratio: Option<&serde_json::Number>,
    ) -> Result<Self, Invalid> {
        if max_open.is_none() && min_resolved_ratio.is_none() {
            return Err(Invalid::new(
                "A severity's threshold states maxOpen, minResolvedRatio or both.",
            ));
        }
        if let Some(max) = max_open.filter(|m| !(0..=MAX_OPEN).contains(m)) {
            return Err(Invalid(format!(
                "maxOpen is between 0 and {MAX_OPEN}; {max} is not."
            )));
        }
        Ok(Self {
            max_open,
            min_resolved_ratio: min_resolved_ratio
                .map(|ratio| Ratio::require(ratio, "minResolvedRatio", true))
                .transpose()?,
        })
    }
}

/// The built-in types a scan's own steps examine and record — the ones a scope may name.
pub const BUILT_IN_TYPES: [FindingType; 7] = [
    FindingType::Vulnerability,
    FindingType::Secret,
    FindingType::Iac,
    FindingType::Sast,
    FindingType::Quality,
    FindingType::Eol,
    FindingType::License,
];

/// In a scope, the source that stands for every declared source. Never a slug: a slug is two
/// characters at least, of letters, digits and inner hyphens.
pub const ANY_SOURCE: &str = "*";

/// What a findings rule reads: a built-in step of a scan, a plugin, or one tool of a declared source's
/// imports — each examined in its own way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolScope {
    BuiltIn(FindingType),
    Plugin(String),
    /// A declared source's slug, and the tool's name lowercased as the import keys it.
    Imported {
        source: String,
        tool: String,
    },
    /// One tool, whichever declared source deposited it — `import:*/<tool>`.
    ///
    /// A source's slug is unique across the installation and each product's pipeline has its own, so
    /// a rule naming one source measures one product: a template every project opens could bind such
    /// a line for none of them. The repositories judged are still the project's own, and a source's
    /// key only deposits on the repositories it is restricted to — the star widens which source may
    /// have spoken, never whose findings are counted.
    ImportedFromAnySource {
        tool: String,
    },
}

impl ToolScope {
    /// `builtin:sast`, `plugin:<id>`, `import:<source>/<tool>` — the fingerprint's own tool key.
    #[must_use]
    pub fn key(&self) -> String {
        match self {
            Self::BuiltIn(kind) => format!("builtin:{kind}"),
            Self::Plugin(id) => format!("plugin:{id}"),
            Self::Imported { source, tool } => format!("import:{source}/{tool}"),
            Self::ImportedFromAnySource { tool } => format!("import:{ANY_SOURCE}/{tool}"),
        }
    }

    /// A scope as a rule names it, refused in words.
    ///
    /// # Errors
    /// [`Invalid`]: a built-in type no step examines, a plugin id the manifests refuse, an imported tool
    /// that is not `import:<source>/<tool>`.
    pub fn parse(value: &str) -> Result<Self, Invalid> {
        let scope = java_strip(value);
        if let Some(name) = scope.strip_prefix("builtin:") {
            return FindingType::from_wire(name)
                .filter(|t| BUILT_IN_TYPES.contains(t))
                .map(Self::BuiltIn)
                .ok_or_else(|| {
                    let mut listed: Vec<String> = BUILT_IN_TYPES
                        .iter()
                        .map(|t| format!("builtin:{t}"))
                        .collect();
                    listed.sort();
                    Invalid(format!(
                        "\"{}\" names no built-in step; one of {}.",
                        clip(scope, 60),
                        listed.join(", ")
                    ))
                });
        }
        if let Some(id) = scope.strip_prefix("plugin:") {
            return crate::plugins::require_id(
                Some(id),
                "it enters every issue's fingerprint and is never renamed.",
            )
            .map(|()| Self::Plugin(id.to_owned()))
            .map_err(|refused| Invalid(format!("\"{}\": {refused}", clip(scope, 60))));
        }
        if let Some(rest) = scope.strip_prefix("import:") {
            let (source, tool) = rest.split_once('/').unwrap_or(("", ""));
            let tool = java_strip(tool).to_lowercase();
            let any = source == ANY_SOURCE;
            let slug = any
                || source.len() >= 2
                    && source.len() <= 40
                    && source.bytes().enumerate().all(|(i, b)| {
                        b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || (b == b'-' && i != 0 && i != source.len() - 1)
                    });
            if !slug
                || tool.is_empty()
                || tool.chars().count() > 100
                || tool.contains(',')
                || tool.chars().any(is_control)
            {
                return Err(Invalid(format!(
                    "\"{}\" is no imported tool: import:<source>/<tool>, the declared source's slug and the tool's name as it declares it.",
                    clip(scope, 60)
                )));
            }
            return Ok(if any {
                Self::ImportedFromAnySource { tool }
            } else {
                Self::Imported {
                    source: source.to_owned(),
                    tool,
                }
            });
        }
        Err(Invalid(format!(
            "A scope is builtin:<step>, plugin:<id> or import:<source>/<tool>{}",
            if scope.is_empty() {
                "; one is empty.".to_owned()
            } else {
                format!("; \"{}\" is none of them.", clip(scope, 60))
            }
        )))
    }
}

pub const MAX_SCOPE_PATTERNS: usize = 20;

/// The packages a coverage rule measures, as patterns over package paths: `**` any number of segments,
/// `*` any run within one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageScope {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

impl CoverageScope {
    fn new(include: Vec<String>, exclude: Vec<String>) -> Result<Self, Invalid> {
        let include = scope_patterns(include, "include")?;
        let exclude = scope_patterns(exclude, "exclude")?;
        if include.is_empty() && exclude.is_empty() {
            return Err(Invalid::new(
                "A coverage scope names at least one pattern, in include or exclude; leave the scope out to measure the whole report.",
            ));
        }
        Ok(Self { include, exclude })
    }

    /// Whether a package's path is in the scope.
    #[must_use]
    pub fn matches(&self, path: &str) -> bool {
        let segments: Vec<&str> = if path.is_empty() {
            Vec::new()
        } else {
            path.split('/').collect()
        };
        let included =
            self.include.is_empty() || self.include.iter().any(|p| pattern_matches(p, &segments));
        included && !self.exclude.iter().any(|p| pattern_matches(p, &segments))
    }

    /// The scope as a reader of a measurement reads it.
    #[must_use]
    pub fn describe(&self) -> String {
        let included = if self.include.is_empty() {
            "every package".to_owned()
        } else {
            format!("packages matching {}", self.include.join(", "))
        };
        if self.exclude.is_empty() {
            included
        } else {
            format!("{included}, excluding {}", self.exclude.join(", "))
        }
    }
}

fn scope_patterns(given: Vec<String>, what: &str) -> Result<Vec<String>, Invalid> {
    if given.len() > MAX_SCOPE_PATTERNS {
        return Err(Invalid(format!(
            "A coverage scope's {what} holds at most {MAX_SCOPE_PATTERNS} patterns."
        )));
    }
    let mut seen = BTreeSet::new();
    for raw in &given {
        let checked = check_pattern(raw, what)?;
        if !seen.insert(checked.clone()) {
            return Err(Invalid(format!(
                "The pattern \"{}\" is in {what} twice.",
                clip(&checked, 60)
            )));
        }
    }
    Ok(seen.into_iter().collect())
}

fn check_pattern(raw: &str, what: &str) -> Result<String, Invalid> {
    let pattern = java_strip(raw);
    let quoted = format!("\"{}\"", clip(pattern, 60));
    if pattern.is_empty() {
        return Err(Invalid(format!(
            "A pattern in the coverage scope's {what} is empty."
        )));
    }
    if pattern.chars().count() > MAX_PATTERN || pattern.chars().any(is_control) {
        return Err(Invalid(format!(
            "A coverage scope's pattern is 1 to {MAX_PATTERN} characters, without control characters."
        )));
    }
    if pattern.contains('\\') {
        return Err(Invalid(format!(
            "The pattern {quoted} carries a backslash: segments are separated by /, whatever the system the report was written on."
        )));
    }
    for wildcard in ['?', '[', ']', '{', '}', '!'] {
        if pattern.contains(wildcard) {
            return Err(Invalid(format!(
                "The pattern {quoted} carries \"{wildcard}\": only * (within a segment) and ** (any number of segments) are wildcards here."
            )));
        }
    }
    if pattern.starts_with('/') || pattern.ends_with('/') || pattern.contains("//") {
        return Err(Invalid(format!(
            "The pattern {quoted} has an empty segment: package paths have no leading or trailing slash — write **/ to match anywhere, /** for everything below."
        )));
    }
    if !pattern.contains('/') && pattern.contains('.') {
        return Err(Invalid(format!(
            "The pattern {quoted} reads like a dotted package name; packages are matched as paths — write {}.",
            clip(&pattern.replace('.', "/"), 60)
        )));
    }
    for segment in pattern.split('/') {
        if segment == "." || segment == ".." {
            return Err(Invalid(format!(
                "The pattern {quoted} has a \"{segment}\" segment; a package path has none."
            )));
        }
        if segment.contains("**") && segment != "**" {
            return Err(Invalid(format!(
                "The pattern {quoted} uses ** inside a segment; ** stands for whole segments (**/service/**), * for characters within one (*-api)."
            )));
        }
    }
    Ok(pattern.to_owned())
}

/// Segment by segment, `**` taking none or more: the furthest positions reachable after each pattern
/// segment, so nothing backtracks exponentially.
fn pattern_matches(pattern: &str, path: &[&str]) -> bool {
    let mut reachable = vec![false; path.len() + 1];
    reachable[0] = true;
    for part in pattern.split('/') {
        let mut next = vec![false; path.len() + 1];
        if part == "**" {
            let mut any = false;
            for i in 0..=path.len() {
                any |= reachable[i];
                next[i] = any;
            }
        } else {
            for i in 0..path.len() {
                if reachable[i] && segment_matches(part, path[i]) {
                    next[i + 1] = true;
                }
            }
        }
        reachable = next;
    }
    reachable[path.len()]
}

/// One segment against one `*`-pattern: greedy with a single backtrack point.
fn segment_matches(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti, mut star, mut resume) = (0, 0, None, 0);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            resume = ti;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            resume += 1;
            ti = resume;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub const MAX_PREFIX: usize = 500;
pub const MAX_VERSIONS: usize = 100;
pub const MAX_VERSION: usize = 255;

/// One package an organisation requires, by package-URL prefix, and the versions of it it allows —
/// exact, or Maven ranges on a `pkg:maven/` package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedComponent {
    pub purl_prefix: String,
    /// Sorted, distinct.
    pub versions: Vec<String>,
}

/// The prefix stripped, or a refusal.
fn require_prefix(purl_prefix: &str) -> Result<String, Invalid> {
    let prefix = java_strip(purl_prefix);
    if !prefix.starts_with("pkg:")
        || prefix.chars().count() <= 4
        || prefix.chars().count() > MAX_PREFIX
        || prefix
            .chars()
            .any(|c| is_java_whitespace(c) || is_control(c))
        || prefix.contains('@')
    {
        return Err(Invalid(format!(
            "A package is named by a package URL without its version, pkg:type/namespace/name, at most {MAX_PREFIX} characters; \"{}\" is not one.",
            clip(prefix, 60)
        )));
    }
    Ok(prefix.to_owned())
}

fn ends_on_separator(prefix: &str) -> bool {
    prefix.ends_with(['/', '?', '#'])
}

fn refuse_ending_on_separator(prefix: &str) -> Result<(), Invalid> {
    if ends_on_separator(prefix) {
        let trimmed = &prefix[..prefix.len() - 1];
        return Err(Invalid(format!(
            "A package-URL prefix stops before the separator, never on it: \"{}\" names no package. Write \"{}\" for every package it continues with /, @, ? or # — a namespace's packages — or name one package in full.",
            clip(prefix, 60),
            clip(trimmed, 60)
        )));
    }
    Ok(())
}

/// Whether a component's package URL is the prefix's package: exactly it, or it continued with `@`,
/// `/`, `?` or `#` — `pkg:npm/left` must not name `pkg:npm/left-pad`.
#[must_use]
pub fn names(prefix: &str, purl: &str) -> bool {
    purl.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['@', '/', '?', '#']))
}

impl AllowedComponent {
    fn new(purl_prefix: &str, versions: &[String]) -> Result<Self, Invalid> {
        let prefix = require_prefix(purl_prefix)?;
        if versions.is_empty() || versions.len() > MAX_VERSIONS {
            return Err(Invalid(format!(
                "A package lists 1 to {MAX_VERSIONS} allowed versions; {prefix} lists {}.",
                versions.len()
            )));
        }
        let mut sorted = BTreeSet::new();
        for version in versions {
            let kept = java_strip(version);
            if kept.is_empty() || kept.chars().count() > MAX_VERSION || kept.chars().any(is_control)
            {
                return Err(Invalid(format!(
                    "An allowed version of {prefix} is 1 to {MAX_VERSION} characters; one is not."
                )));
            }
            sorted.insert(kept.to_owned());
        }
        Ok(Self {
            purl_prefix: prefix,
            versions: sorted.into_iter().collect(),
        })
    }

    /// As a person declares it on a draft: a range only on a Maven package, and one that reads; a prefix
    /// ending on a separator refused (never normalised: the stored text is the digest).
    fn declared(purl_prefix: &str, versions: &[String]) -> Result<Self, Invalid> {
        let component = Self::new(purl_prefix, versions)?;
        for version in &component.versions {
            if !MavenVersionRange::looks_like_range(version) {
                continue;
            }
            if !component.maven() {
                return Err(Invalid(format!(
                    "A version range is read in Maven's order, and applies to a pkg:maven/ package only; {} is not one — list the versions it allows.",
                    clip(&component.purl_prefix, 60)
                )));
            }
            MavenVersionRange::parse(version)?;
        }
        refuse_ending_on_separator(&component.purl_prefix)?;
        Ok(component)
    }

    fn maven(&self) -> bool {
        self.purl_prefix.starts_with("pkg:maven/")
    }

    /// Whether the SBOM's stated version is allowed: written here exactly, or within a range here on a
    /// Maven package.
    #[must_use]
    pub fn allows(&self, version: &str) -> bool {
        self.versions.iter().any(|v| v == version)
            || (self.maven()
                && self
                    .versions
                    .iter()
                    .filter_map(|v| MavenVersionRange::read(v))
                    .any(|range| range.contains(version)))
    }

    /// Whether the prefix ends on a separator — kept readable when stored.
    #[must_use]
    pub fn ends_on_separator(&self) -> bool {
        ends_on_separator(&self.purl_prefix)
    }
}

// ------------------------------------------------------------------ the rule

/// A rule bound to a line: its kind's parameters, and the age its evidence may have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    DependencyAnalysis {
        max_age_days: i64,
        require_schedule: bool,
        thresholds: BTreeMap<Severity, SeverityThreshold>,
    },
    FindingsThreshold {
        /// Sorted by key.
        scopes: Vec<ToolScope>,
        max_age_days: i64,
        thresholds: BTreeMap<Severity, SeverityThreshold>,
    },
    CoverageThreshold {
        max_age_days: i64,
        metric: Metric,
        minimum_ratio: Ratio,
        aggregation: Aggregation,
        scope: Option<CoverageScope>,
    },
    TestSuitePassed {
        max_age_days: i64,
        /// Sorted, distinct.
        suite_patterns: Vec<String>,
        minimum_tests: i64,
    },
    ComponentVersions {
        max_age_days: i64,
        /// Sorted by prefix.
        components: Vec<AllowedComponent>,
    },
    ComponentPresent {
        max_age_days: i64,
        /// Sorted, distinct.
        purl_prefixes: Vec<String>,
    },
    ChangeReview {
        max_age_days: i64,
        minimum_approvals: i64,
        window_days: i64,
        minimum_ratio: Ratio,
        branch: Option<String>,
    },
}

/// The values of a canonical form, written as Jackson writes them.
enum Canon {
    Object(BTreeMap<&'static str, Canon>),
    Array(Vec<Canon>),
    Text(String),
    Int(i64),
    Bool(bool),
    /// A decimal, its text as `BigDecimal.toString` writes it.
    Decimal(String),
}

impl Canon {
    fn write(&self, out: &mut String) {
        match self {
            Self::Object(fields) => {
                out.push('{');
                for (i, (key, value)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let _ = write!(out, "{}:", Value::String((*key).to_owned()));
                    value.write(out);
                }
                out.push('}');
            }
            Self::Array(values) => {
                out.push('[');
                for (i, value) in values.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    value.write(out);
                }
                out.push(']');
            }
            Self::Text(text) => {
                let _ = write!(out, "{}", Value::String(text.clone()));
            }
            Self::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Bool(b) => {
                let _ = write!(out, "{b}");
            }
            Self::Decimal(text) => out.push_str(text),
        }
    }
}

fn thresholds_node(thresholds: &BTreeMap<Severity, SeverityThreshold>) -> Canon {
    Canon::Object(
        thresholds
            .iter()
            .map(|(severity, threshold)| {
                let mut entry = BTreeMap::new();
                if let Some(max) = threshold.max_open {
                    entry.insert("maxOpen", Canon::Int(max));
                }
                if let Some(ratio) = &threshold.min_resolved_ratio {
                    entry.insert("minResolvedRatio", Canon::Decimal(ratio.text()));
                }
                (severity.wire_name(), Canon::Object(entry))
            })
            .collect(),
    )
}

impl Rule {
    #[must_use]
    pub const fn kind(&self) -> Kind {
        match self {
            Self::DependencyAnalysis { .. } => Kind::DependencyAnalysis,
            Self::FindingsThreshold { .. } => Kind::FindingsThreshold,
            Self::CoverageThreshold { .. } => Kind::CoverageThreshold,
            Self::TestSuitePassed { .. } => Kind::TestSuitePassed,
            Self::ComponentVersions { .. } => Kind::ComponentVersions,
            Self::ComponentPresent { .. } => Kind::ComponentPresent,
            Self::ChangeReview { .. } => Kind::ChangeReview,
        }
    }

    #[must_use]
    pub const fn max_age_days(&self) -> i64 {
        match self {
            Self::DependencyAnalysis { max_age_days, .. }
            | Self::FindingsThreshold { max_age_days, .. }
            | Self::CoverageThreshold { max_age_days, .. }
            | Self::TestSuitePassed { max_age_days, .. }
            | Self::ComponentVersions { max_age_days, .. }
            | Self::ComponentPresent { max_age_days, .. }
            | Self::ChangeReview { max_age_days, .. } => *max_age_days,
        }
    }

    /// Keys sorted, no whitespace: the stored bound rule, and what the content digest reads.
    #[must_use]
    pub fn canonical(&self) -> String {
        let mut node: BTreeMap<&'static str, Canon> = BTreeMap::new();
        node.insert("kind", Canon::Text(self.kind().wire_name().to_owned()));
        node.insert("maxAgeDays", Canon::Int(self.max_age_days()));
        match self {
            Self::DependencyAnalysis {
                require_schedule,
                thresholds,
                ..
            } => {
                node.insert("requireSchedule", Canon::Bool(*require_schedule));
                if !thresholds.is_empty() {
                    node.insert("thresholds", thresholds_node(thresholds));
                }
            }
            Self::FindingsThreshold {
                scopes, thresholds, ..
            } => {
                node.insert(
                    "scopes",
                    Canon::Array(scopes.iter().map(|s| Canon::Text(s.key())).collect()),
                );
                node.insert("thresholds", thresholds_node(thresholds));
            }
            Self::CoverageThreshold {
                metric,
                minimum_ratio,
                aggregation,
                scope,
                ..
            } => {
                node.insert("metric", Canon::Text(metric.wire_name().to_owned()));
                node.insert("minimumRatio", Canon::Decimal(minimum_ratio.text()));
                node.insert(
                    "aggregation",
                    Canon::Text(aggregation.wire_name().to_owned()),
                );
                // Only when present: a rule bound before scopes existed keeps its bytes.
                if let Some(scope) = scope {
                    let mut written = BTreeMap::new();
                    let list = |patterns: &[String]| {
                        Canon::Array(patterns.iter().map(|p| Canon::Text(p.clone())).collect())
                    };
                    if !scope.include.is_empty() {
                        written.insert("include", list(&scope.include));
                    }
                    if !scope.exclude.is_empty() {
                        written.insert("exclude", list(&scope.exclude));
                    }
                    node.insert("scope", Canon::Object(written));
                }
            }
            Self::TestSuitePassed {
                suite_patterns,
                minimum_tests,
                ..
            } => {
                // One pattern keeps the key it always had; several are a list under a key of their own.
                match suite_patterns.as_slice() {
                    [one] => {
                        node.insert("suitePattern", Canon::Text(one.clone()));
                    }
                    several => {
                        node.insert(
                            "suitePatterns",
                            Canon::Array(several.iter().map(|p| Canon::Text(p.clone())).collect()),
                        );
                    }
                }
                node.insert("minimumTests", Canon::Int(*minimum_tests));
            }
            Self::ChangeReview {
                minimum_approvals,
                window_days,
                minimum_ratio,
                branch,
                ..
            } => {
                node.insert("minimumApprovals", Canon::Int(*minimum_approvals));
                node.insert("windowDays", Canon::Int(*window_days));
                node.insert("minimumRatio", Canon::Decimal(minimum_ratio.text()));
                if let Some(branch) = branch {
                    node.insert("branch", Canon::Text(branch.clone()));
                }
            }
            Self::ComponentVersions { components, .. } => {
                node.insert(
                    "components",
                    Canon::Array(
                        components
                            .iter()
                            .map(|c| {
                                Canon::Object(BTreeMap::from([
                                    ("purlPrefix", Canon::Text(c.purl_prefix.clone())),
                                    (
                                        "versions",
                                        Canon::Array(
                                            c.versions
                                                .iter()
                                                .map(|v| Canon::Text(v.clone()))
                                                .collect(),
                                        ),
                                    ),
                                ]))
                            })
                            .collect(),
                    ),
                );
            }
            Self::ComponentPresent { purl_prefixes, .. } => {
                node.insert(
                    "components",
                    Canon::Array(
                        purl_prefixes
                            .iter()
                            .map(|p| {
                                Canon::Object(BTreeMap::from([(
                                    "purlPrefix",
                                    Canon::Text(p.clone()),
                                )]))
                            })
                            .collect(),
                    ),
                );
            }
        }
        let mut out = String::new();
        Canon::Object(node).write(&mut out);
        out
    }

    /// SHA-256 of the canonical form: what a measurement names as the rule it applied.
    #[must_use]
    pub fn digest(&self) -> String {
        sha256_hex(self.canonical())
    }

    /// A rule as a person binds it now, refused in words — a key another kind takes is refused, never
    /// ignored.
    ///
    /// # Errors
    /// [`Invalid`] naming what is wrong.
    pub fn parse(node: &Value) -> Result<Self, Invalid> {
        read(node, true)
    }

    /// A stored canonical form read back: a check added after it was bound must not refuse it.
    ///
    /// # Errors
    /// [`Invalid`] for a stored text that is not a rule — a defect, not the caller's input.
    pub fn from_canonical(canonical: &str) -> Result<Self, Invalid> {
        let node: Value = serde_json::from_str(canonical)
            .map_err(|_| Invalid::new("A stored rule does not read as JSON."))?;
        read(&node, false)
    }

    /// What an audit entry says of a bound rule.
    #[must_use]
    pub fn described(&self) -> String {
        let days = self.max_age_days();
        format!(
            "bound to {}, evidence at most {days} {} old, rule sha256 {}",
            self.kind(),
            if days == 1 { "day" } else { "days" },
            &self.digest()[..12]
        )
    }
}

fn require_age(days: i64) -> Result<i64, Invalid> {
    if (1..=MAX_AGE_DAYS).contains(&days) {
        Ok(days)
    } else {
        Err(Invalid(format!(
            "maxAgeDays is between 1 and {MAX_AGE_DAYS}; {days} is not."
        )))
    }
}

fn present<'a>(node: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    node.get(name).filter(|v| !v.is_null())
}

fn text(node: &Map<String, Value>, name: &str) -> Result<Option<String>, Invalid> {
    match present(node, name) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(Invalid(format!("{name} is a string."))),
    }
}

fn integer(node: &Map<String, Value>, name: &str) -> Result<Option<i64>, Invalid> {
    match present(node, name) {
        None => Ok(None),
        Some(Value::Number(n)) => n
            .as_i64()
            .filter(|v| i32::try_from(*v).is_ok())
            .map(Some)
            .ok_or_else(|| Invalid(format!("{name} is a whole number."))),
        Some(_) => Err(Invalid(format!("{name} is a whole number."))),
    }
}

fn boolean(node: &Map<String, Value>, name: &str) -> Result<Option<bool>, Invalid> {
    match present(node, name) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(Invalid(format!("{name} is true or false."))),
    }
}

fn number<'a>(
    node: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a serde_json::Number>, Invalid> {
    match present(node, name) {
        None => Ok(None),
        Some(Value::Number(n)) => Ok(Some(n)),
        Some(_) => Err(Invalid(format!("{name} is a number — 0.6 for 60 %."))),
    }
}

fn strings(values: &[Value], refusal: &str) -> Result<Vec<String>, Invalid> {
    values
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| Invalid(refusal.to_owned()))
        })
        .collect()
}

fn allowed_keys(kind: Kind) -> &'static [&'static str] {
    match kind {
        Kind::DependencyAnalysis => &["requireSchedule", "thresholds"],
        Kind::FindingsThreshold => &["scopes", "thresholds"],
        Kind::CoverageThreshold => &["aggregation", "metric", "minimumRatio", "scope"],
        Kind::TestSuitePassed => &["minimumTests", "suitePattern", "suitePatterns"],
        Kind::ComponentVersions | Kind::ComponentPresent => &["components"],
        Kind::ChangeReview => &["branch", "minimumApprovals", "minimumRatio", "windowDays"],
    }
}

fn read(node: &Value, stated: bool) -> Result<Rule, Invalid> {
    let Value::Object(node) = node else {
        return Err(Invalid::new(
            "A rule is an object: its kind, its maximum age and its parameters.",
        ));
    };
    let kind = named(
        Kind::ALL,
        Kind::wire_name,
        text(node, "kind")?.as_deref(),
        "kind",
    )?;
    let max_age = integer(node, "maxAgeDays")?.ok_or_else(|| {
        Invalid::new(
            "State the rule's maximum age, maxAgeDays — how old its evidence may be; a rule without one is refused.",
        )
    })?;
    let allowed = allowed_keys(kind);
    for (key, value) in node {
        if value.is_null() || key == "kind" || key == "maxAgeDays" {
            continue;
        }
        if !allowed.contains(&key.as_str()) {
            return Err(Invalid(format!(
                "A {kind} rule takes no \"{}\"; it takes {}.",
                clip(key, 40),
                allowed.join(", ")
            )));
        }
    }
    // Each kind's parameters are read first, then its record's own checks run — the age first among
    // them — in Java's order, so that two faults in one rule are answered with the same one.
    Ok(match kind {
        Kind::DependencyAnalysis => {
            let require_schedule = boolean(node, "requireSchedule")?.ok_or_else(|| {
                Invalid::new(
                    "State whether the repository's schedule must match the maximum age, requireSchedule — true or false.",
                )
            })?;
            let thresholds = thresholds(present(node, "thresholds"))?;
            Rule::DependencyAnalysis {
                max_age_days: require_age(max_age)?,
                require_schedule,
                thresholds,
            }
        }
        Kind::FindingsThreshold => {
            let scopes = scopes(present(node, "scopes"))?;
            let thresholds = thresholds(present(node, "thresholds"))?;
            let max_age_days = require_age(max_age)?;
            let scopes = distinct_scopes(scopes)?;
            if thresholds.is_empty() {
                return Err(Invalid::new(
                    "A findings rule states a threshold for at least one severity — \"no plaintext secret\" is every count at zero.",
                ));
            }
            Rule::FindingsThreshold {
                scopes,
                max_age_days,
                thresholds,
            }
        }
        Kind::CoverageThreshold => {
            let metric = named(
                Metric::ALL,
                Metric::wire_name,
                text(node, "metric")?.as_deref(),
                "metric",
            )?;
            let ratio = number(node, "minimumRatio")?.ok_or_else(|| {
                Invalid::new("State the minimum coverage, minimumRatio — 0.8 for 80 %.")
            })?;
            let aggregation = named(
                Aggregation::ALL,
                Aggregation::wire_name,
                text(node, "aggregation")?.as_deref(),
                "aggregation",
            )?;
            let scope = coverage_scope(present(node, "scope"))?;
            Rule::CoverageThreshold {
                max_age_days: require_age(max_age)?,
                metric,
                minimum_ratio: Ratio::require(ratio, "minimumRatio", false)?,
                aggregation,
                scope,
            }
        }
        Kind::TestSuitePassed => {
            let patterns = suite_patterns(node)?;
            let minimum = integer(node, "minimumTests")?.ok_or_else(|| {
                Invalid::new(
                    "State the least number of tests the matching suites must run, minimumTests.",
                )
            })?;
            test_suite(require_age(max_age)?, &patterns, minimum)?
        }
        Kind::ComponentVersions => {
            let components = components(present(node, "components"), stated)?;
            Rule::ComponentVersions {
                max_age_days: require_age(max_age)?,
                components: distinct_components(components)?,
            }
        }
        Kind::ComponentPresent => {
            let prefixes = present_prefixes(present(node, "components"), stated)?;
            Rule::ComponentPresent {
                max_age_days: require_age(max_age)?,
                purl_prefixes: distinct_prefixes(prefixes)?,
            }
        }
        Kind::ChangeReview => {
            let approvals = integer(node, "minimumApprovals")?.ok_or_else(|| {
                Invalid::new(
                    "State how many people other than the author must approve a change, minimumApprovals — 1 for a peer.",
                )
            })?;
            let window = integer(node, "windowDays")?.ok_or_else(|| {
                Invalid::new("State how far back the merged changes are counted, windowDays — 30 for the last month.")
            })?;
            let ratio = number(node, "minimumRatio")?.ok_or_else(|| {
                Invalid::new(
                    "State the share of merged changes that must have been approved, minimumRatio — 1 for every one.",
                )
            })?;
            let branch = text(node, "branch")?;
            let max_age_days = require_age(max_age)?;
            if !(1..=MAX_APPROVALS).contains(&approvals) {
                return Err(Invalid(format!(
                    "minimumApprovals is 1 to {MAX_APPROVALS} — a review by nobody is no review; {approvals} is not."
                )));
            }
            if !(1..=MAX_AGE_DAYS).contains(&window) {
                return Err(Invalid(format!(
                    "windowDays is between 1 and {MAX_AGE_DAYS}; {window} is not."
                )));
            }
            Rule::ChangeReview {
                max_age_days,
                minimum_approvals: approvals,
                window_days: window,
                minimum_ratio: Ratio::require(ratio, "minimumRatio", false)?,
                branch: branch.map(|b| branch_name(&b)).transpose()?,
            }
        }
    })
}

fn branch_name(value: &str) -> Result<String, Invalid> {
    let branch = java_strip(value);
    if branch.is_empty()
        || branch.chars().count() > MAX_BRANCH
        || branch.contains("..")
        || branch
            .chars()
            .any(|c| is_control(c) || is_java_whitespace(c) || "~^:?*[\\".contains(c))
    {
        return Err(Invalid(format!(
            "branch names one branch, 1 to {MAX_BRANCH} characters as Git writes it — main, release/2026; leave it out for the default branch."
        )));
    }
    Ok(branch.to_owned())
}

fn test_suite(
    max_age_days: i64,
    patterns: &[Option<String>],
    minimum_tests: i64,
) -> Result<Rule, Invalid> {
    if patterns.is_empty() || patterns.len() > MAX_SUITE_PATTERNS {
        return Err(Invalid(format!(
            "A test rule names 1 to {MAX_SUITE_PATTERNS} suite patterns — *Test for unit tests, *IT for functional ones; each must be met."
        )));
    }
    let mut sorted = BTreeSet::new();
    for pattern in patterns {
        let pattern = java_strip(pattern.as_deref().unwrap_or(""));
        if pattern.is_empty()
            || pattern.chars().count() > MAX_PATTERN
            || pattern.chars().any(is_control)
        {
            return Err(Invalid(format!(
                "A suite pattern names the suites, 1 to {MAX_PATTERN} characters — com.example.arch.*, * for any run and ? for one character."
            )));
        }
        sorted.insert(pattern.to_owned());
    }
    if !(1..=MAX_TESTS).contains(&minimum_tests) {
        return Err(Invalid::new(
            "minimumTests is at least 1: a suite that ran nothing proves nothing.",
        ));
    }
    Ok(Rule::TestSuitePassed {
        max_age_days,
        suite_patterns: sorted.into_iter().collect(),
        minimum_tests,
    })
}

fn thresholds(node: Option<&Value>) -> Result<BTreeMap<Severity, SeverityThreshold>, Invalid> {
    let mut thresholds = BTreeMap::new();
    let Some(node) = node else {
        return Ok(thresholds);
    };
    let Value::Object(fields) = node else {
        return Err(Invalid::new(
            "thresholds is an object: each severity, and what it may hold.",
        ));
    };
    for (name, threshold) in fields {
        let severity = named(Severity::ALL, Severity::wire_name, Some(name), "severity")?;
        let Value::Object(threshold) = threshold else {
            return Err(Invalid(format!(
                "The {severity} threshold is an object — maxOpen, minResolvedRatio."
            )));
        };
        for (key, value) in threshold {
            if key != "maxOpen" && key != "minResolvedRatio" && !value.is_null() {
                return Err(Invalid(format!(
                    "A severity's threshold takes maxOpen and minResolvedRatio; \"{}\" is neither.",
                    clip(key, 40)
                )));
            }
        }
        thresholds.insert(
            severity,
            SeverityThreshold::new(
                integer(threshold, "maxOpen")?,
                number(threshold, "minResolvedRatio")?,
            )?,
        );
    }
    Ok(thresholds)
}

fn scopes(node: Option<&Value>) -> Result<Vec<ToolScope>, Invalid> {
    let Some(Value::Array(values)) = node else {
        return Err(Invalid::new(
            "A findings rule names its scopes — builtin:sast, plugin:<id>, import:<source>/<tool>.",
        ));
    };
    let mut scopes = Vec::new();
    for value in values {
        let Value::String(scope) = value else {
            return Err(Invalid::new(
                "A scope is a string, builtin:<step>, plugin:<id> or import:<source>/<tool>.",
            ));
        };
        scopes.push(ToolScope::parse(scope)?);
    }
    Ok(scopes)
}

fn distinct_scopes(mut scopes: Vec<ToolScope>) -> Result<Vec<ToolScope>, Invalid> {
    if scopes.is_empty() || scopes.len() > MAX_SCOPES {
        return Err(Invalid(format!(
            "A findings rule names 1 to {MAX_SCOPES} scopes."
        )));
    }
    let mut keys = BTreeSet::new();
    for scope in &scopes {
        if !keys.insert(scope.key()) {
            return Err(Invalid(format!(
                "The scope {} is named twice.",
                scope.key()
            )));
        }
    }
    scopes.sort_by_key(ToolScope::key);
    Ok(scopes)
}

fn coverage_scope(node: Option<&Value>) -> Result<Option<CoverageScope>, Invalid> {
    let Some(node) = node else {
        return Ok(None);
    };
    let Value::Object(fields) = node else {
        return Err(Invalid::new(
            "scope is an object — include and exclude, each a list of patterns over package paths, **/service/**.",
        ));
    };
    for (key, value) in fields {
        if key != "include" && key != "exclude" && !value.is_null() {
            return Err(Invalid(format!(
                "A coverage scope takes include and exclude; \"{}\" is neither.",
                clip(key, 40)
            )));
        }
    }
    let list = |what: &str| -> Result<Vec<String>, Invalid> {
        match present(fields, what) {
            None => Ok(Vec::new()),
            Some(Value::Array(values)) => strings(
                values,
                &format!("A pattern in the coverage scope's {what} is a string."),
            ),
            Some(_) => Err(Invalid(format!(
                "The coverage scope's {what} is a list of patterns."
            ))),
        }
    };
    CoverageScope::new(list("include")?, list("exclude")?).map(Some)
}

fn suite_patterns(node: &Map<String, Value>) -> Result<Vec<Option<String>>, Invalid> {
    let one = present(node, "suitePattern");
    let several = present(node, "suitePatterns");
    if one.is_some() && several.is_some() {
        return Err(Invalid::new(
            "A test rule names its suites once: suitePattern for one pattern, or suitePatterns for several — not both.",
        ));
    }
    match several {
        None => Ok(vec![text(node, "suitePattern")?]),
        Some(Value::Array(values)) => Ok(strings(
            values,
            "A suite pattern is a string — *Test, com.example.arch.*.",
        )?
        .into_iter()
        .map(Some)
        .collect()),
        Some(_) => Err(Invalid::new(
            "suitePatterns is a list of patterns — [\"*Test\", \"*IT\"].",
        )),
    }
}

fn components(node: Option<&Value>, stated: bool) -> Result<Vec<AllowedComponent>, Invalid> {
    let Some(Value::Array(values)) = node else {
        return Err(Invalid::new(
            "A component rule declares its packages, components: each a purlPrefix and its allowed versions.",
        ));
    };
    let mut components = Vec::new();
    for value in values {
        let Value::Object(component) = value else {
            return Err(Invalid::new(
                "A declared package is an object, purlPrefix and versions.",
            ));
        };
        let Some(Value::Array(versions)) = component.get("versions") else {
            return Err(Invalid::new(
                "A declared package lists its allowed versions, versions.",
            ));
        };
        let versions = strings(
            versions,
            "An allowed version is a string, as the SBOM writes it.",
        )?;
        let prefix = text(component, "purlPrefix")?.unwrap_or_default();
        components.push(if stated {
            AllowedComponent::declared(&prefix, &versions)?
        } else {
            AllowedComponent::new(&prefix, &versions)?
        });
    }
    Ok(components)
}

fn distinct_components(
    mut components: Vec<AllowedComponent>,
) -> Result<Vec<AllowedComponent>, Invalid> {
    if components.is_empty() || components.len() > MAX_COMPONENTS {
        return Err(Invalid(format!(
            "A component rule declares 1 to {MAX_COMPONENTS} packages."
        )));
    }
    let mut prefixes = BTreeSet::new();
    for component in &components {
        if !prefixes.insert(component.purl_prefix.clone()) {
            return Err(Invalid(format!(
                "The package {} is declared twice.",
                component.purl_prefix
            )));
        }
    }
    components.sort_by(|a, b| a.purl_prefix.cmp(&b.purl_prefix));
    Ok(components)
}

fn present_prefixes(node: Option<&Value>, stated: bool) -> Result<Vec<String>, Invalid> {
    let Some(Value::Array(values)) = node else {
        return Err(Invalid::new(
            "A presence rule declares its packages, components: each a purlPrefix.",
        ));
    };
    let mut prefixes = Vec::new();
    for value in values {
        let Value::Object(component) = value else {
            return Err(Invalid::new(
                "A declared package is an object, its purlPrefix.",
            ));
        };
        for (key, field) in component {
            if key == "purlPrefix" || field.is_null() {
                continue;
            }
            return Err(Invalid(if key == "versions" {
                format!(
                    "A component_present rule asks for a package whatever its version, and {} lists versions — bind component_versions to judge them.",
                    clip(&text(component, "purlPrefix")?.unwrap_or_default(), 60)
                )
            } else {
                format!(
                    "A declared package takes a purlPrefix; \"{}\" is not one.",
                    clip(key, 40)
                )
            }));
        }
        let prefix = require_prefix(&text(component, "purlPrefix")?.unwrap_or_default())?;
        if stated {
            refuse_ending_on_separator(&prefix)?;
        }
        prefixes.push(prefix);
    }
    Ok(prefixes)
}

fn distinct_prefixes(prefixes: Vec<String>) -> Result<Vec<String>, Invalid> {
    if prefixes.is_empty() || prefixes.len() > MAX_COMPONENTS {
        return Err(Invalid(format!(
            "A presence rule declares 1 to {MAX_COMPONENTS} packages."
        )));
    }
    let mut sorted = BTreeSet::new();
    for prefix in prefixes {
        if !sorted.insert(prefix.clone()) {
            return Err(Invalid(format!("The package {prefix} is declared twice.")));
        }
    }
    Ok(sorted.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_star_stands_for_every_source_and_only_as_the_whole_source() {
        let any = ToolScope::parse(" import:*/SonarQube ").expect("a scope");
        assert_eq!(
            any,
            ToolScope::ImportedFromAnySource {
                tool: "sonarqube".to_owned()
            }
        );
        // The key is what a rule's canonical form stores: it reads back as the same scope.
        assert_eq!(any.key(), "import:*/sonarqube");
        assert_eq!(ToolScope::parse(&any.key()).expect("read back"), any);
        // A star is the whole source or nothing: no pattern over slugs, and still a tool to name.
        for refused in [
            "import:ci-*/sonarqube",
            "import:**/sonarqube",
            "import:*/",
            "import:*",
        ] {
            assert!(ToolScope::parse(refused).is_err(), "{refused}");
        }
        // One source and every source are two scopes of one rule, each with its own figures.
        let rule = Rule::parse(&serde_json::json!({
            "kind": "findings_threshold", "maxAgeDays": 8,
            "scopes": ["import:quality/sonarqube", "import:*/sonarqube"],
            "thresholds": {"high": {"maxOpen": 0}}
        }))
        .expect("a rule");
        assert!(
            rule.canonical()
                .contains("\"import:*/sonarqube\",\"import:quality/sonarqube\"")
        );
    }

    #[test]
    fn a_ratio_is_compared_exactly() {
        let ratio = |text: &str| {
            let number: serde_json::Number = serde_json::from_str(text).expect("a number");
            Ratio::require(&number, "r", true).expect("a ratio")
        };
        assert!(ratio("0.6").at_least(3, 5));
        assert!(!ratio("0.6").at_least(2, 5));
        assert!(ratio("0").at_least(0, 0));
        assert_eq!(ratio("1.000").text(), "1");
        assert_eq!(ratio("0.0100").text(), "0.01");
    }

    #[test]
    fn a_coverage_scope_matches_paths() {
        let scope = CoverageScope::new(
            vec!["**/service/**".to_owned()],
            vec!["**/generated/**".to_owned()],
        )
        .expect("a scope");
        assert!(scope.matches("service"));
        assert!(scope.matches("org/example/service/impl"));
        assert!(!scope.matches("org/example/service/generated/x"));
        assert!(!scope.matches("org/example"));
        assert!(segment_matches("*-api", "ledger-api"));
        assert!(!segment_matches("*-api", "ledger-ui"));
    }

    #[test]
    fn a_package_url_prefix_names_its_package_and_not_its_neighbour() {
        assert!(names("pkg:npm/left", "pkg:npm/left@1.0.0"));
        assert!(!names("pkg:npm/left", "pkg:npm/left-pad@1.0.0"));
        let ledger =
            AllowedComponent::new("pkg:maven/com.example/ledger", &["[1.17,2.0)".to_owned()])
                .expect("a component");
        assert!(ledger.allows("1.18.2"));
        assert!(!ledger.allows("2.0"));
    }
}
