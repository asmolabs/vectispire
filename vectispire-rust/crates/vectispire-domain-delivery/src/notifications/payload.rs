//! The stored payload — Java's `NotificationPayload`, `NotificationSelection` and the issue's contribution
//! to a message.

use crate::backlog::Filed;
use crate::issue::{FindingType, Severity};
use serde::{Deserialize, Serialize};

/// How many issues a message names; the rest are counted. A body with four hundred entries is a denial of
/// service against its reader, and the API is there for the full list.
pub const MAX_DETAILED_ISSUES: usize = 10;

/// The threshold of a deployment that set none, or set one nobody can read.
pub const DEFAULT_MIN_SEVERITY: Severity = Severity::High;

/// What a scan changed, as queued and as the generic webhook receives it — **a data contract**: Java's
/// relay reads what this one queued, and the reverse.
///
/// Jackson's form, field for field: snake_case, in `@JsonPropertyOrder`'s order, `message_id` left out
/// until the outbox stamps it (`@JsonInclude(NON_NULL)`); an absent number reads as zero, as Jackson reads a
/// missing primitive.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Payload {
    /// First, so chat receivers that read only this field still show something readable.
    pub text: String,
    pub target: String,
    #[serde(default)]
    pub scan_id: i64,
    #[serde(default)]
    pub new_count: i32,
    #[serde(default)]
    pub reopened_count: i32,
    #[serde(default)]
    pub resolved_count: i32,
    #[serde(default)]
    pub kev_count: i64,
    pub min_severity: String,
    #[serde(default)]
    pub issues: Vec<Detail>,
    #[serde(default)]
    pub truncated: i32,
    /// Set by the outbox: delivery is at least once, and this is the key a receiver recognises a repeat by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
}

/// One named issue. Every member is written, `null` included (`@JsonInclude(ALWAYS)`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Detail {
    #[serde(default)]
    pub id: i64,
    pub identifier: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub severity: Option<String>,
    #[serde(rename = "is_kev", default)]
    pub kev: bool,
    pub epss_score: Option<f64>,
    #[serde(rename = "package")]
    pub package_name: Option<String>,
    pub file_path: Option<String>,
    /// The most useful field for whoever reads the alert.
    pub fix_versions: Option<String>,
    pub link: Option<String>,
}

/// An issue's contribution to a message — deliberately narrower than the issue.
#[derive(Debug, Clone, PartialEq)]
pub struct NotifiableIssue {
    pub id: i64,
    pub identifier: Option<String>,
    pub kind: FindingType,
    pub severity: Severity,
    pub kev: bool,
    pub epss_score: Option<f64>,
    pub package_name: Option<String>,
    pub file_path: Option<String>,
    pub fix_versions: Option<String>,
    pub link: Option<String>,
}

impl From<&Filed> for NotifiableIssue {
    fn from(filed: &Filed) -> Self {
        let issue = &filed.issue;
        Self {
            id: filed.id,
            identifier: issue.identifier.clone(),
            kind: issue.kind,
            severity: issue.severity,
            kev: issue.kev,
            epss_score: issue.epss_score,
            package_name: issue.package_name.clone(),
            file_path: issue.file_path.clone(),
            fix_versions: issue.fix_versions.clone(),
            link: issue.link.clone(),
        }
    }
}

impl From<&NotifiableIssue> for Detail {
    fn from(issue: &NotifiableIssue) -> Self {
        Self {
            id: issue.id,
            identifier: issue.identifier.clone(),
            kind: Some(issue.kind.wire_name().to_owned()),
            severity: Some(issue.severity.wire_name().to_owned()),
            kev: issue.kev,
            epss_score: issue.epss_score,
            package_name: issue.package_name.clone(),
            file_path: issue.file_path.clone(),
            fix_versions: issue.fix_versions.clone(),
            link: issue.link.clone(),
        }
    }
}

/// Which issues deserve a message — Java's `NotificationSelection`: only on change, and only above a
/// threshold, since one notification per scan teaches people to filter the channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selection {
    pub min_severity: Severity,
    /// An actively exploited vulnerability passes **whatever its severity**: a threshold alone discards a
    /// "medium" being exploited today, the one thing the KEV signal exists to surface.
    pub always_on_kev: bool,
}

impl Selection {
    /// **Quality findings never qualify**, whatever their severity: Semgrep maps `ERROR` to `high`, and the
    /// first scan with SAST on would announce several hundred issues. An unreadable severity is `unknown`,
    /// which ranks lowest.
    #[must_use]
    pub fn notable(self, issues: &[NotifiableIssue]) -> Vec<NotifiableIssue> {
        issues
            .iter()
            .filter(|issue| issue.kind != FindingType::Quality)
            .filter(|issue| {
                (self.always_on_kev && issue.kev) || issue.severity.is_at_least(self.min_severity)
            })
            .cloned()
            .collect()
    }
}

/// The issues a message is about, already selected — Java's `NotificationPayload.Delta`.
#[derive(Debug, Clone, PartialEq)]
pub struct Delta<'a> {
    pub target_name: &'a str,
    pub scan_id: i64,
    pub new_issues: &'a [NotifiableIssue],
    pub reopened_issues: &'a [NotifiableIssue],
    pub resolved_count: i32,
    pub min_severity: Severity,
}

impl Payload {
    /// Java's `NotificationService.buildScanDelta`: the notable issues only, and nothing at all when none is.
    #[must_use]
    pub fn of_delta(
        target_name: &str,
        scan_id: i64,
        new_issues: &[NotifiableIssue],
        reopened_issues: &[NotifiableIssue],
        resolved_count: i32,
        selection: Selection,
    ) -> Option<Self> {
        let notable_new = selection.notable(new_issues);
        let notable_reopened = selection.notable(reopened_issues);
        (!notable_new.is_empty() || !notable_reopened.is_empty()).then(|| {
            Self::of(&Delta {
                target_name,
                scan_id,
                new_issues: &notable_new,
                reopened_issues: &notable_reopened,
                resolved_count,
                min_severity: selection.min_severity,
            })
        })
    }

    /// Java's `NotificationPayload.of`.
    #[must_use]
    pub fn of(delta: &Delta<'_>) -> Self {
        let all: Vec<&NotifiableIssue> = delta
            .new_issues
            .iter()
            .chain(delta.reopened_issues)
            .collect();
        let kev_count = all.iter().filter(|issue| issue.kev).count();

        let mut parts = Vec::new();
        if !delta.new_issues.is_empty() {
            parts.push(format!("{} new issue(s)", delta.new_issues.len()));
        }
        if !delta.reopened_issues.is_empty() {
            parts.push(format!("{} reappeared", delta.reopened_issues.len()));
        }
        if kev_count > 0 {
            parts.push(format!("{kev_count} actively exploited"));
        }
        let mut text = format!("Vectispire — {}: {}", delta.target_name, parts.join(", "));
        if delta.resolved_count > 0 {
            text.push_str(&format!(" ({} resolved)", delta.resolved_count));
        }

        Self {
            text,
            target: delta.target_name.to_owned(),
            scan_id: delta.scan_id,
            new_count: count(delta.new_issues.len()),
            reopened_count: count(delta.reopened_issues.len()),
            resolved_count: delta.resolved_count,
            kev_count: i64::from(count(kev_count)),
            min_severity: delta.min_severity.wire_name().to_owned(),
            issues: all
                .iter()
                .take(MAX_DETAILED_ISSUES)
                .map(|issue| Detail::from(*issue))
                .collect(),
            truncated: count(all.len().saturating_sub(MAX_DETAILED_ISSUES)),
            message_id: None,
        }
    }

    /// The body as Jackson writes the record — what the webhook posts and what its signature covers.
    ///
    /// # Errors
    /// The payload does not serialize — never, for these types.
    pub fn encoded(&self) -> serde_json::Result<String> {
        serde_json::to_value(self).map(|value| super::jackson_json(&value))
    }
}

/// A list's length as Java's `int`: a scan does not hold two billion issues.
fn count(length: usize) -> i32 {
    i32::try_from(length).unwrap_or(i32::MAX)
}
