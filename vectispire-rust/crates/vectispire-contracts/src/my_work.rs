//! What waits for the reader themself, and whom they can ask — the simplified view's home ("My work") and its
//! "Who to ask" page. **Read about the caller only, never about an account named in a path**: there is no id to
//! change in a URL to read somebody else's.

use serde::Deserialize;
use serde::Serialize;

/// `GET /api/v1/me/checklist-lines`, one entry a project: the lines of its open checklist that ask the caller —
/// those of the profiles linked to the caller's account, still without an answer or with a carried one waiting
/// for confirmation, the weekly reminder's own count. Only a project the caller may fill in, so the link it
/// offers never opens on "Project not found.".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ChecklistLinesForYou {
    pub project_id: i64,
    pub project_name: String,
    /// The profiles the lines are asked of, as the checklist names them: `Architect`, `Product owner`.
    pub profiles: Vec<String>,
    /// A line naming two of the caller's profiles counts once.
    pub open_lines: usize,
}

/// A person to ask, by the name they are shown under — never their address, which this page does not hand out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Person {
    /// `None` for an account whose display name is unset or reads like an address, and whose sign-in name does
    /// too: the person is still listed, so that "nobody" is never said of a team that has somebody.
    pub name: Option<String>,
}

/// A team the caller belongs to, and its security champions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TeamChampions {
    pub team: String,
    /// Empty when the team has none: the page says so rather than leaving the team out.
    pub champions: Vec<Person>,
}

/// Somebody else linked to a profile of a checklist the caller fills in: who answers the lines the caller cannot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProjectContact {
    pub project_id: i64,
    pub project_name: String,
    pub profile: String,
    pub person: Person,
}

/// `GET /api/v1/me/who-to-ask`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct WhoToAsk {
    pub teams: Vec<TeamChampions>,
    /// The active CISOs, who set the release rules.
    pub cisos: Vec<Person>,
    pub checklist_contacts: Vec<ProjectContact>,
}
