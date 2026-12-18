//! Platforms whose support has ended — the pure half of Java's `EndOfLifeService`, with `LifeCycle`,
//! `Version` and `Purls`. The control plane fetches endoflife.date's catalogue and caches it
//! (`vectispire_server::prepare::end_of_life`); everything that can go wrong without a network — a version
//! compared as a string prefix, a date read askew, a purl carrying its architecture — is here.
//!
//! **A whole class of risk carries no CVE**: a runtime out of support will not receive a fix for the
//! *next* vulnerability. Two places in a Syft SBOM answer it — the `distro` block (the base image's
//! operating system, which no package lookup finds) and the packages, matched by purl against the
//! catalogue's index.
//!
//! **The identifier is a fingerprint input**: `EOL-<product>-<cycle>`, stable from one patch of a cycle
//! to the next — "python 3.9" reaches its end, not "python 3.9.18" — so the issue keeps its triage when the
//! patch moves.

use crate::catalogue::{Catalogue, Distro};
use crate::issue::Severity;
use crate::scan_artifacts::jackson::as_text;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use time::Date;
use vectispire_kernel::instant::Instant;
use vectispire_kernel::text::{java_strip, java_trim};

/// `Setting.EOL_ENABLED`: `"true"` by default (no row); any other stored value is off.
pub const ENABLED_SETTING: &str = "eol_detection_enabled";
/// `Setting.EOL_WARN_DAYS`: `180` by default.
pub const WARN_DAYS_SETTING: &str = "eol_warn_days";
/// The finding's source.
pub const SOURCE: &str = "endoflife.date";
/// Where the catalogue is: `https://endoflife.date/api/v1`.
pub const API_ROOT: &str = "https://endoflife.date/api/v1";

/// `LifeCycle.DEFAULT_WARNING_WINDOW`, in days.
const DEFAULT_WARNING_DAYS: i64 = 180;

/// Whether detection runs, and how far ahead it warns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detection {
    /// Switched off: the type is not examined, and its issues stay as they are — "we stopped looking" is
    /// not "it is fixed".
    Off,
    On(WarningWindow),
}

impl Detection {
    /// From the two settings' stored values — `None` for no row, which is the catalogue's default.
    /// `SettingsService.isEnabled`: exactly `"true"`.
    #[must_use]
    pub fn from_settings(enabled: Option<&str>, warn_days: Option<&str>) -> Self {
        if enabled.unwrap_or("true") == "true" {
            Self::On(WarningWindow::from_setting(warn_days))
        } else {
            Self::Off
        }
    }
}

/// How many days before a cycle's end it is reported, at medium. Beyond it, nothing: flagging a version
/// supported for another three years teaches people to filter the type out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WarningWindow {
    days: i64,
}

impl Default for WarningWindow {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl WarningWindow {
    /// `LifeCycle.DEFAULT_WARNING_WINDOW`: 180 days.
    pub const DEFAULT: Self = Self {
        days: DEFAULT_WARNING_DAYS,
    };

    /// `SettingsService.asInt` then `EndOfLifeService.warningWindow`: the stored value `String.trim()`med
    /// and read as an `int`; unreadable is the default, and so is a negative one.
    #[must_use]
    pub fn from_setting(stored: Option<&str>) -> Self {
        stored
            .and_then(|value| java_trim(value).parse::<i32>().ok())
            .filter(|days| *days >= 0)
            .map_or_else(Self::default, Self::days)
    }

    #[must_use]
    pub fn days(days: i32) -> Self {
        Self {
            days: i64::from(days.max(0)),
        }
    }
}

/// One release cycle, as the catalogue publishes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    name: Option<String>,
    eol_from: Option<Date>,
    eol: Option<bool>,
    maintained: Option<bool>,
    latest: Option<String>,
}

/// A product and its cycles.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Product {
    releases: Vec<Release>,
}

/// A version's numeric components: `"9.7 (Plow)"` is `[9, 7]`, `"3.12.1-rc1"` is `[3, 12, 1]`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Version(Vec<i32>);

/// A component past `Integer.MAX_VALUE`. Java's `Integer.parseInt` throws, and the whole pass is absent —
/// so is it here: the step did not run, and the backlog is left alone.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the version {0:?} has a component beyond an int")]
pub struct UnreadableVersion(String);

/// The zero of each run of ten decimal digits `Character.isDigit(char)` reads — every `Nd` character of
/// the Basic Multilingual Plane, as JDK 25 lists them (a digit beyond it is a surrogate pair to `charAt`,
/// and no digit). Written from the JVM's own answer, and held to it by `versions.jsonl`.
const JAVA_DIGIT_ZEROS: [u32; 37] = [
    0x0030, 0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0BE6, 0x0C66, 0x0CE6,
    0x0D66, 0x0DE6, 0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80,
    0x1A90, 0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0,
    0xFF10,
];

/// `Character.digit(c, 10)` for a `char` Java calls a digit, `None` for any other.
fn java_digit(c: char) -> Option<u32> {
    let code = u32::from(c);
    JAVA_DIGIT_ZEROS
        .iter()
        .find_map(|zero| code.checked_sub(*zero).filter(|value| *value < 10))
}

impl Version {
    /// `Version.parse`: the first word, cut on dots; each chunk's leading digits, stopping at the first
    /// chunk with none — after it the numbers no longer line up with the cycle's.
    ///
    /// **Digits are Java's, other scripts' included** (`٣.٩` is 3.9): everywhere else an id or a port in
    /// another script is refused, loudly, but here ASCII alone was silent — the version matched no cycle,
    /// the finding was absent from a pass that succeeded, and the issue Java had opened for it resolved.
    fn parse(version: Option<&str>) -> Result<Self, UnreadableVersion> {
        let cleaned = java_trim(version.unwrap_or_default())
            .split(' ')
            .next()
            .unwrap_or_default();
        let mut parts = Vec::new();
        for chunk in cleaned.split('.') {
            let digits: Vec<u32> = chunk.chars().map_while(java_digit).collect();
            if digits.is_empty() {
                break;
            }
            // `Integer.parseInt`: beyond an `int` is thrown, never wrapped.
            let part = digits
                .iter()
                .try_fold(0_i32, |part, &digit| {
                    part.checked_mul(10)?
                        .checked_add(i32::try_from(digit).ok()?)
                })
                .ok_or_else(|| UnreadableVersion(cleaned.to_owned()))?;
            parts.push(part);
        }
        Ok(Self(parts))
    }

    /// Component by component, never by string prefix: "3.14" starts with "3.1", and a prefix test files
    /// Python 3.14 under a cycle that closed years ago.
    fn is_cycle_of(&self, other: &Self) -> bool {
        !self.0.is_empty() && other.0.starts_with(&self.0)
    }
}

impl Product {
    /// `LifeCycle.matchRelease`: the longest matching cycle — `8.1` over `8` for `8.1.3`; the first of two
    /// as long.
    fn release_of(&self, version: &str) -> Result<Option<&Release>, UnreadableVersion> {
        let wanted = Version::parse(Some(version))?;
        let mut best: Option<(&Release, usize)> = None;
        for release in &self.releases {
            let cycle = Version::parse(release.name.as_deref())?;
            if cycle.is_cycle_of(&wanted) && best.is_none_or(|(_, length)| cycle.0.len() > length) {
                best = Some((release, cycle.0.len()));
            }
        }
        Ok(best.map(|(release, _)| release))
    }

    /// `LifeCycle.recommendedVersion`: the first maintained cycle not marked ended — its latest release,
    /// or its name.
    fn recommended(&self) -> Option<&str> {
        self.releases
            .iter()
            .filter(|r| r.maintained == Some(true) && r.eol != Some(true))
            .find_map(|r| {
                r.latest
                    .as_deref()
                    .or(r.name.as_deref())
                    .filter(|name| !java_strip(name).is_empty())
            })
    }
}

impl Release {
    /// `LifeCycle.assess`. Past its end (or flagged ended) is **high** — nothing will be fixed tomorrow; an
    /// end inside the window is medium; not maintained with no date is high — the deadline has no date,
    /// which is worse, not milder.
    fn assess(&self, today: Date, window: WarningWindow) -> Option<Severity> {
        if self.eol == Some(true) || self.eol_from.is_some_and(|end| end <= today) {
            return Some(Severity::High);
        }
        if let Some(end) = self.eol_from {
            let days_left = (end - today).whole_days();
            if (0..=window.days).contains(&days_left) {
                return Some(Severity::Medium);
            }
        }
        if self.maintained == Some(false) && self.eol_from.is_none() {
            return Some(Severity::High);
        }
        None
    }
}

/// `LifeCycle.parseProduct`: `None` when the answer has no `result` object — an unknown product, cached as
/// such. Read field by field, never bound by name: a change of the catalogue's spelling must not give a
/// product with no releases, every version reported supported.
///
/// `releases` is iterated as Jackson iterates a node: an array's elements, an object's values.
#[must_use]
pub fn parse_product(payload: &Value) -> Option<Product> {
    let result = payload.get("result").filter(|r| r.is_object())?;
    let releases: Vec<&Value> = match result.get("releases") {
        Some(Value::Array(releases)) => releases.iter().collect(),
        Some(Value::Object(releases)) => releases.values().collect(),
        _ => Vec::new(),
    };
    Some(Product {
        releases: releases
            .into_iter()
            .map(|release| Release {
                name: text_or_none(release.get("name")),
                eol_from: text_or_none(release.get("eolFrom"))
                    .as_deref()
                    .and_then(parse_date),
                eol: release.get("isEol").and_then(Value::as_bool),
                maintained: release.get("isMaintained").and_then(Value::as_bool),
                latest: text_or_none(release.get("latest").and_then(|l| l.get("name"))),
            })
            .collect(),
    })
}

/// `LifeCycle.textOrNull`: a JSON string that is not blank, as it is.
fn text_or_none(node: Option<&Value>) -> Option<String> {
    node.and_then(Value::as_str)
        .filter(|text| !java_strip(text).is_empty())
        .map(str::to_owned)
}

/// `LifeCycle.parseDate`: the first ten characters as an ISO date (`LocalDate.parse`, strict: four-digit
/// year, two-digit month and day, a real day). Anything else is no date.
#[must_use]
fn parse_date(value: &str) -> Option<Date> {
    let head = value.as_bytes().get(..10)?;
    let digits = |range: std::ops::Range<usize>| -> Option<u16> {
        let part = head.get(range)?;
        part.iter()
            .all(u8::is_ascii_digit)
            .then(|| part.iter().fold(0, |n, d| n * 10 + u16::from(d - b'0')))
    };
    if head[4] != b'-' || head[7] != b'-' {
        return None;
    }
    let month = time::Month::try_from(u8::try_from(digits(5..7)?).ok()?).ok()?;
    let day = u8::try_from(digits(8..10)?).ok()?;
    Date::from_calendar_date(i32::from(digits(0..4)?), month, day).ok()
}

/// The catalogue's purl index: normalised purl → product name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PurlIndex(HashMap<String, String>);

impl PurlIndex {
    /// `LifeCycle.parseIdentifierIndex`: empty when the answer has no `result` array. An entry counts with
    /// an identifier and a product name (`asText("")`, the name `String.trim()`med); a later entry for the
    /// same purl replaces an earlier one.
    #[must_use]
    pub fn parse(payload: &Value) -> Self {
        let Some(Value::Array(entries)) = payload.get("result") else {
            return Self::default();
        };
        Self(
            entries
                .iter()
                .filter_map(|entry| {
                    let identifier = as_text(entry.get("identifier")).unwrap_or_default();
                    let product = as_text(entry.get("product").and_then(|p| p.get("name")))
                        .unwrap_or_default();
                    let product = java_trim(&product);
                    (!identifier.is_empty() && !product.is_empty())
                        .then(|| (normalize_purl(&identifier), product.to_owned()))
                })
                .collect(),
        )
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// `Purls.normalize`: `pkg:type/namespace/name`, lower-cased, without version, qualifiers, subpath or
/// trailing slashes. A SBOM purl carries a version and qualifiers where the catalogue's carry neither;
/// compared as they are they match nothing, which looks exactly like "no known end of life".
#[must_use]
pub fn normalize_purl(purl: &str) -> String {
    let mut value = java_trim(purl);
    for separator in ['?', '#'] {
        if let Some(cut) = value.find(separator) {
            value = &value[..cut];
        }
    }
    if let Some(at) = value.rfind('@').filter(|at| *at > 0) {
        value = &value[..at];
    }
    let lower = value.to_lowercase();
    // `replaceAll("/+$", "")`: Java's `$` also matches before a final line terminator, which then stays.
    let (body, terminator) = split_final_terminator(&lower);
    format!("{}{terminator}", body.trim_end_matches('/'))
}

/// The text and the line terminator Java's `$` (without `MULTILINE`) may stand before.
fn split_final_terminator(text: &str) -> (&str, &str) {
    for terminator in ["\r\n", "\n", "\r", "\u{85}", "\u{2028}", "\u{2029}"] {
        if let Some(body) = text.strip_suffix(terminator) {
            return (body, terminator);
        }
    }
    (text, "")
}

/// What an SBOM offers the lookup: a product of the catalogue and the version found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The catalogue's product name — part of the finding's identifier.
    pub product: String,
    pub version: String,
    /// The package's name, or the distribution's.
    pub label: String,
    /// `None` for a distribution: Syft writes no purl for the operating system.
    pub purl: Option<String>,
}

impl Candidate {
    /// The distribution, as a candidate — once the catalogue has answered that its id is a product.
    #[must_use]
    pub fn of_distro(distro: &Distro) -> Self {
        Self {
            product: distro.id.clone(),
            version: distro.version.clone(),
            label: distro.label.clone(),
            purl: None,
        }
    }

    /// `LifeCycle.packageCandidates`: the packages with a purl and a version whose purl the index knows.
    #[must_use]
    pub fn of_packages(catalogue: &Catalogue, index: &PurlIndex) -> Vec<Self> {
        if index.is_empty() {
            return Vec::new();
        }
        catalogue
            .packages
            .iter()
            .filter_map(|package| {
                let purl = package.purl.as_ref()?;
                let version = package
                    .version
                    .as_deref()
                    .filter(|v| !java_strip(v).is_empty())?;
                let product = index.0.get(&normalize_purl(purl))?;
                Some(Self {
                    product: product.clone(),
                    version: java_trim(version).to_owned(),
                    label: package.name.clone().unwrap_or_else(|| product.clone()),
                    purl: Some(purl.clone()),
                })
            })
            .collect()
    }
}

/// One cycle past its end, or about to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndOfLifeFinding {
    pub product: String,
    /// The cycle's name as the catalogue publishes it: `3.9`, `10`.
    pub cycle: String,
    pub severity: Severity,
    /// The finding's package name: the package's, or the distribution's.
    pub label: String,
    /// The version found.
    pub version: String,
    pub purl: Option<String>,
    /// The most recent maintained release — what "fix this" means here, carried as the fix versions.
    pub recommended: Option<String>,
}

impl EndOfLifeFinding {
    /// `EOL-<product>-<cycle>`: a fingerprint input.
    #[must_use]
    pub fn identifier(&self) -> String {
        format!("EOL-{}-{}", self.product, self.cycle)
    }

    /// `fixed` when a maintained release exists to move to, `unknown` otherwise.
    #[must_use]
    pub const fn fix_state(&self) -> &'static str {
        if self.recommended.is_some() {
            "fixed"
        } else {
            "unknown"
        }
    }

    #[must_use]
    pub fn link(&self) -> String {
        format!("https://endoflife.date/{}", self.product)
    }

    /// `EndOfLifeService.describe`: the issue's description, through the scan's descriptions — an
    /// end-of-life finding with no sentence would show an identifier alone.
    #[must_use]
    pub fn description(&self) -> String {
        format!(
            "{} {} belongs to a cycle whose security support has ended or is about to. No fix will be published for this component's next vulnerability, whatever it turns out to be.",
            self.label, self.version
        )
    }
}

/// `EndOfLifeService.findings`' loop, once every product the candidates name has been looked up: one
/// finding per cycle past its end or inside the window, **deduplicated on the cycle** — an image can list a
/// runtime as a distribution and as a package, as `3.9` and `3.9.1`.
///
/// `products` answers `None` for a product the catalogue does not know.
///
/// # Errors
/// A version with a component beyond an `int`: Java's pass throws, and the step is absent.
pub fn assess<'p>(
    candidates: &[Candidate],
    products: impl Fn(&str) -> Option<&'p Product>,
    now: Instant,
    window: WarningWindow,
) -> Result<Vec<EndOfLifeFinding>, UnreadableVersion> {
    // `LifeCycle.today`: the catalogue's dates are UTC days.
    let today = now.offset_date_time().date();
    let mut seen = HashSet::new();
    let mut findings = Vec::new();
    for candidate in candidates {
        let Some(product) = products(&candidate.product) else {
            continue;
        };
        let Some(release) = product.release_of(&candidate.version)? else {
            continue;
        };
        // A matched cycle has a name: an absent one parses to no component and matches nothing.
        let cycle = release.name.clone().unwrap_or_default();
        if !seen.insert(format!("{} {cycle}", candidate.product)) {
            continue;
        }
        if let Some(severity) = release.assess(today, window) {
            findings.push(EndOfLifeFinding {
                product: candidate.product.clone(),
                cycle,
                severity,
                label: candidate.label.clone(),
                version: candidate.version.clone(),
                purl: candidate.purl.clone(),
                recommended: product.recommended().map(str::to_owned),
            });
        }
    }
    Ok(findings)
}

/// `API_ROOT + "/products/" + URLEncoder.encode(name, UTF_8) + "/"`: a distribution's id comes from the
/// agent's SBOM, and must not become a path of its own.
#[must_use]
pub fn product_url(root: &str, name: &str) -> String {
    format!("{root}/products/{}/", form_urlencode(name))
}

/// `API_ROOT + "/identifiers/purl/"`.
#[must_use]
pub fn index_url(root: &str) -> String {
    format!("{root}/identifiers/purl/")
}

/// `URLEncoder.encode(…, UTF_8)`: letters, digits and `.-*_` as they are, a space as `+`, every other
/// byte of the UTF-8 encoding as `%XX`, upper case.
fn form_urlencode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'*' | b'_' => {
                out.push(char::from(byte));
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// The string rules a contract fixes, exposed for the JVM's values in `tests/java_parity.rs`.
#[doc(hidden)]
pub mod parity {
    /// `Version.parse`'s components, or `None` where `Integer.parseInt` throws.
    #[must_use]
    pub fn version(text: &str) -> Option<Vec<i32>> {
        super::Version::parse(Some(text)).ok().map(|v| v.0)
    }

    /// `LifeCycle.parseDate`, as `yyyy-mm-dd`.
    #[must_use]
    pub fn date(text: &str) -> Option<String> {
        super::parse_date(text).map(|d| d.to_string())
    }

    /// `URLEncoder.encode(text, UTF_8)`.
    #[must_use]
    pub fn form_urlencode(text: &str) -> String {
        super::form_urlencode(text)
    }
}

#[cfg(test)]
mod tests;
