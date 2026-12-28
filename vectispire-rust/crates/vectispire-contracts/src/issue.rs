//! The wire side of the domain's `issue`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::issue`.

use vectispire_kernel::text::java_trim;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// Declared worst first, so the derived order reads "more severe is smaller".
    pub enum Severity {
        Critical => "critical",
        High => "high",
        Medium => "medium",
        Low => "low",
        Negligible => "negligible",
        Unknown => "unknown",
    }
}

impl Severity {
    /// Java's `Severity.of`: trimmed, case-folded, and `Unknown` for anything unreadable —
    /// including an absent value. Only for values *read*; a severity a caller *sends* as a
    /// threshold must be refused when unreadable, see [`crate::gate::SeverityRequest::parse`].
    #[must_use]
    pub fn lenient(value: Option<&str>) -> Self {
        value
            .and_then(|v| Self::from_wire(&java_trim(v).to_lowercase()))
            .unwrap_or(Self::Unknown)
    }

    /// At least as severe as `threshold`.
    #[must_use]
    pub fn is_at_least(self, threshold: Self) -> bool {
        self <= threshold
    }

    /// As a threshold, fails on more issues than `other`. A *lower* severity is the stricter
    /// threshold; getting this backwards lets a pipeline raise its own bar to `critical` and turn
    /// everything green.
    #[must_use]
    pub fn is_stricter_threshold_than(self, other: Self) -> bool {
        self > other
    }
}

wire_enum! {
    pub enum FindingType {
        Vulnerability => "vulnerability",
        Secret => "secret",
        Iac => "iac",
        License => "license",
        Eol => "eol",
        Sast => "sast",
        AiReview => "ai_review",
        Plugin => "plugin",
        Imported => "imported",
        Quality => "quality",
    }
}

impl FindingType {
    /// Fingerprinted by the tool that made it rather than by a package.
    #[must_use]
    pub const fn tool_scoped(self) -> bool {
        matches!(self, Self::Plugin | Self::Imported)
    }
}

wire_enum! {
    pub enum TriageStatus {
        UnderReview => "under_review",
        Affected => "affected",
        PendingApproval => "pending_approval",
        NotAffected => "not_affected",
        WillNotFix => "will_not_fix",
        Fixed => "fixed",
    }
}

impl TriageStatus {
    /// A settled decision takes the issue out of the open backlog's count.
    #[must_use]
    pub const fn is_settled(self) -> bool {
        matches!(self, Self::NotAffected | Self::WillNotFix | Self::Fixed)
    }

    /// An exception: a settled status that is not a fix — the product said not to be affected, or the risk
    /// accepted. **Always two people** (lot I §4): its author never approves it, whatever the four-eyes setting
    /// and whatever the author's role, and until a second person does it is `pending_approval` and hides
    /// nothing. A `fixed` is the next scan's to contradict, and stays under the setting.
    #[must_use]
    pub const fn is_exception(self) -> bool {
        matches!(self, Self::NotAffected | Self::WillNotFix)
    }

    /// Java's `fromWireName`: trimmed and case-folded.
    #[must_use]
    pub fn lenient(value: &str) -> Option<Self> {
        Self::from_wire(&java_trim(value).to_lowercase())
    }
}

wire_enum! {
    pub enum IssueState {
        Open => "open",
        Resolved => "resolved",
    }
}
