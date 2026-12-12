//! A repository's security grade and the badge that publishes it — Java's `CandidateScore` (decision
//! 0036's formula with its production weights), `SecurityGrade`, the open backlog as
//! `SecurityScorecardService.Terms` counts it, and `SvgBadgeGenerator`.
//!
//! **The badge is an external contract** (`GET /api/v1/scorecards/badges/{token}.svg`, embedded in
//! READMEs): its bytes are Java's, proven by the JVM (`parity/Inbound.java`). The grade is what it
//! carries, so the formula, the bands and the counting are Java's too — two control planes reading
//! one database must publish the same letter.

use serde::{Deserialize, Serialize};
use vectispire_kernel::wire_enum;

pub mod card;
pub mod simulation;

pub use card::{
    Coverage, GradeCount, Graded, Names, PortfolioScorecard, ScopeReads, SecurityScorecard,
    Subject, TargetGrade, TargetRow, Terms, WeakestTarget, grade_each, portfolio, scope_card,
    target_card,
};

wire_enum! {
    /// A letter grade, or no data, which is not a grade — Java's `SecurityGrade`, by its constants'
    /// names as Jackson writes them.
    pub enum SecurityGrade {
        APlus => "A_PLUS",
        A => "A",
        B => "B",
        C => "C",
        D => "D",
        F => "F",
        /// Nothing in scope was ever scanned to completion (decision 0007): a target nobody examined
        /// used to read A+, on its public badge included.
        NoData => "NO_DATA",
    }
}

impl SecurityGrade {
    /// What the badge prints.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::APlus => "A+",
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
            Self::D => "D",
            Self::F => "F",
            Self::NoData => "no data",
        }
    }

    /// The badge's colour.
    #[must_use]
    pub const fn colour(self) -> &'static str {
        match self {
            Self::APlus => "#4c1",
            Self::A => "#97ca00",
            Self::B => "#dfb317",
            Self::C => "#fe7d37",
            Self::D => "#e05d44",
            Self::F => "#d9534f",
            Self::NoData => "#9f9f9f",
        }
    }

    /// The bands, unchanged by decision 0036.
    #[must_use]
    pub const fn from_score(score: i64) -> Self {
        match score {
            95.. => Self::APlus,
            85..=94 => Self::A,
            70..=84 => Self::B,
            55..=69 => Self::C,
            40..=54 => Self::D,
            _ => Self::F,
        }
    }
}

/// The highest score of grade D: an actively exploited issue caps the score here.
pub const EXPLOITED_CAP: i64 = 54;

/// `CandidateScore.Weights.PROPOSED` — a contract (decision 0036), not a setting: any change moves
/// every badge overnight.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Weights {
    pub exploited: f64,
    pub critical: f64,
    pub high: f64,
    pub medium: f64,
    pub low: f64,
    pub licence: f64,
    pub k: f64,
}

pub const WEIGHTS: Weights = Weights {
    exploited: 25.0,
    critical: 10.0,
    high: 4.0,
    medium: 0.5,
    low: 0.125,
    licence: 4.0,
    k: 55.0,
};

/// One target's open, unsettled backlog by class, and its disallowed licences. Each issue is in exactly
/// one class: an exploited one is not also counted under its severity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub exploited: u64,
    pub critical: u64,
    pub high: u64,
    pub medium: u64,
    pub low: u64,
    pub licences: u64,
}

/// Issues of one target counted together: severity, KEV and state as stored, and how many. Each vocabulary is
/// its enum where the stored text spells one, and the text itself otherwise — the card reads both leniently
/// (case-folded, `closed` as resolved), as Java did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GradingRow {
    pub severity: Option<vectispire_kernel::lenient::Lenient<crate::issue::Severity>>,
    pub kev: bool,
    pub state: Option<vectispire_kernel::lenient::Lenient<crate::issue::IssueState>>,
    pub count: u64,
}

impl Counts {
    /// `Terms.of(rows).weighed(licences)`: open is neither `closed` nor `resolved`, ignoring case (a
    /// missing state is open); the severity upper-cased — none is a medium, anything but critical, high
    /// or medium a low; an exploited issue counts in its own class.
    #[must_use]
    pub fn of(rows: &[GradingRow], licences: u64) -> Self {
        card::Terms::of(rows).weighed(licences)
    }

    /// `Σ wₛ·nₛ` — the risk points.
    #[must_use]
    pub fn risk_points(self, weights: Weights) -> f64 {
        // Counts are far below 2⁵³: the conversion is exact.
        #[allow(clippy::cast_precision_loss)]
        let n = |count: u64| count as f64;
        n(self.exploited) * weights.exploited
            + n(self.critical) * weights.critical
            + n(self.high) * weights.high
            + n(self.medium) * weights.medium
            + n(self.low) * weights.low
            + n(self.licences) * weights.licence
    }

    /// `CandidateScore.exact`: `100 × exp(−Σ wₛ·nₛ / k)`, unrounded and uncapped — what still orders two
    /// targets both rounded to one.
    #[must_use]
    pub fn exact(self, weights: Weights) -> f64 {
        100.0 * (-self.risk_points(weights) / weights.k).exp()
    }

    /// `CandidateScore.of(counts).score()`: `100 × exp(−Σ wₛ·nₛ / k)`, rounded, never below one, held at
    /// [`EXPLOITED_CAP`] when anything open is exploited.
    #[must_use]
    pub fn score(self, weights: Weights) -> i64 {
        let exact = self.exact(weights);
        // In (0, 100]: `Math.round` and `f64::round` agree on a positive value, and it fits.
        #[allow(clippy::cast_possible_truncation)]
        let rounded = exact.round() as i64;
        let score = rounded.max(1);
        if self.exploited > 0 {
            score.min(EXPLOITED_CAP)
        } else {
            score
        }
    }
}

/// The grade a repository's badge carries: none observed — no completed scan — is no data, whatever is
/// open; otherwise the formula over its open backlog and disallowed licences. Coverage is one target of
/// one, so the score is never capped by it.
#[must_use]
pub fn repository_grade(completed_scan: bool, counts: Counts) -> SecurityGrade {
    if completed_scan {
        SecurityGrade::from_score(counts.score(WEIGHTS))
    } else {
        SecurityGrade::NoData
    }
}

/// The SVG of a published badge: `security grade` and the letter, or `unknown` on grey for a
/// repository that vanished between the token's lookup and its grading.
#[must_use]
pub fn badge(grade: Option<SecurityGrade>) -> String {
    match grade {
        Some(grade) => svg_badge("security grade", grade.label(), grade.colour()),
        None => svg_badge("security grade", "unknown", "#555"),
    }
}

/// `SvgBadgeGenerator.generateBadge`, byte for byte: widths from the character counts (UTF-16 units),
/// the text unescaped, as Java writes it — every value here is one of ours.
#[must_use]
pub fn svg_badge(label: &str, grade: &str, colour: &str) -> String {
    let units = |text: &str| i64::try_from(text.encode_utf16().count()).unwrap_or(i64::MAX / 16);
    let label_width = 6 * units(label) + 20;
    let status_width = 7 * units(grade) + 18;
    let total = label_width + status_width;
    let label_x = (label_width * 10) / 2;
    let status_x = (label_width * 10) + (status_width * 10) / 2;
    let label_length = (label_width - 10) * 10;
    let status_length = (status_width - 10) * 10;
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" role="img" aria-label="{label}: {grade}">
  <title>{label}: {grade}</title>
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r">
    <rect width="{total}" height="20" rx="3" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#r)">
    <rect width="{label_width}" height="20" fill="#555"/>
    <rect x="{label_width}" width="{status_width}" height="20" fill="{colour}"/>
    <rect width="{total}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="110">
    <text aria-hidden="true" x="{label_x}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="{label_length}">{label}</text>
    <text x="{label_x}" y="140" transform="scale(.1)" fill="#fff" textLength="{label_length}">{label}</text>
    <text aria-hidden="true" x="{status_x}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="{status_length}">{grade}</text>
    <text x="{status_x}" y="140" transform="scale(.1)" fill="#fff" font-weight="bold" textLength="{status_length}">{grade}</text>
  </g>
</svg>"##
    )
}

/// The path a published badge is read at.
#[must_use]
pub fn badge_path(token: &str) -> String {
    format!("/api/v1/scorecards/badges/{token}.svg")
}

/// Whether a repository's badge is published, and what to paste into a README — the screen's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct BadgeState {
    pub published: bool,
    pub token: Option<String>,
    /// Absent while nothing is published.
    pub url: Option<String>,
}

impl BadgeState {
    #[must_use]
    pub fn of(token: Option<String>) -> Self {
        Self {
            published: token.is_some(),
            url: token.as_deref().map(badge_path),
            token,
        }
    }
}

#[cfg(test)]
mod tests;
