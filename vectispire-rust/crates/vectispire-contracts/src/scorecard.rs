//! The wire side of the domain's `scorecard`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::scorecard`.

pub mod card;
pub mod simulation;

pub use crate::scorecard::card::PortfolioScorecard;
pub use crate::scorecard::card::SecurityScorecard;
use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::wire_enum;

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

/// Whether a repository's badge is published, and what to paste into a README — the screen's.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct BadgeState {
    pub published: bool,
    pub token: Option<String>,
    /// Absent while nothing is published.
    pub url: Option<String>,
}

impl std::fmt::Debug for BadgeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BadgeState")
            .field("published", &self.published)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("url", &self.url.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}
