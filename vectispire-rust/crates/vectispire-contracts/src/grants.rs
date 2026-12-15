//! The wire side of the domain's `grants`: what the interface reads and sends, defined once for the control
//! plane and the browser. The calculations behind it stay in `vectispire_domain::grants`.

use serde::Deserialize;
use serde::Serialize;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// `t_user_target.target_kind` and `t_team_target.target_kind`.
    pub enum GrantKind {
        Repository => "repository",
        Container => "container",
        /// A project grants its repositories and images *as they are at each request* (decision 0023).
        Project => "project",
    }
}

/// A grant as a screen sends it: either member may be missing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GrantRequest {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub id: Option<i64>,
}

/// A grant as the tables hold it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Grant {
    pub kind: GrantKind,
    pub id: i64,
}

impl Grant {
    /// By kind as stored (its text, as Java's `Comparator.comparing(kind)` reads it), then id: the
    /// primary key's order after the owner's column, the same on every engine.
    #[must_use]
    pub fn listing_order(&self, other: &Self) -> std::cmp::Ordering {
        (self.kind.wire_name(), self.id).cmp(&(other.kind.wire_name(), other.id))
    }
}

/// A key's restriction, or any scan target, as the grant tables would name it.
impl From<crate::target::ScanTarget> for Grant {
    fn from(target: crate::target::ScanTarget) -> Self {
        match target {
            crate::target::ScanTarget::Repository(id) => Self {
                kind: GrantKind::Repository,
                id: id.0,
            },
            crate::target::ScanTarget::Container(id) => Self {
                kind: GrantKind::Container,
                id: id.0,
            },
        }
    }
}

/// A grant as the screen sends it back: the replacement is wholesale, so every grant kept is sent again.
impl From<Grant> for GrantRequest {
    fn from(grant: Grant) -> Self {
        Self {
            kind: Some(grant.kind.wire_name().to_owned()),
            id: Some(grant.id),
        }
    }
}

/// The grant a listed one stands for — what the screen ticks and sends back.
impl From<&TargetGrant> for Grant {
    fn from(listed: &TargetGrant) -> Self {
        Self {
            kind: listed.kind,
            id: listed.id,
        }
    }
}

/// A grant as a screen lists it, named by the server: a project is in no list the screen holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct TargetGrant {
    pub kind: GrantKind,
    pub id: i64,
    /// What it is called now; `deleted target` when it is gone — worth seeing rather than hiding.
    pub name: String,
}
