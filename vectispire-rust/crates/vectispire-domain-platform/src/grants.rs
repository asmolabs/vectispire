//! What an account or a team may be granted — Java's `TeamRules.validateTargetKind`, `GrantTargets` and
//! `GrantableTargets.TargetGrant`: one rule for both grant tables, because one resolution
//! (`visibility`) reads them both.
//!
//! **A kind this version does not know is refused, never stored**: it would resolve to no target, so the
//! grant would show on the screen and grant nothing — an access-control row that lies about what it does.

pub use vectispire_contracts::grants::GrantKind;
pub use vectispire_contracts::grants::{Grant, GrantRequest, TargetGrant};

/// A kind nobody wrote. The kind is quoted as sent — `null` when it was missing, as Java prints it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Unknown target kind \"{0}\". Expected: repository, container, project.")]
pub struct UnknownGrantKind(pub String);

/// A target that does not exist or that the granter does not see — one sentence for both, answered 404.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("No {} with id {id}.", kind.wire_name())]
pub struct UngrantableTarget {
    pub kind: GrantKind,
    pub id: i64,
}

/// The grants of a wholesale replacement, as Java reads the body: a missing entry or one with no id is
/// skipped; every other entry's kind must be one of the three; the same pair twice is one grant. The
/// order of first appearance is kept.
pub fn requested(body: &[Option<GrantRequest>]) -> Result<Vec<Grant>, UnknownGrantKind> {
    let mut grants: Vec<Grant> = Vec::new();
    for request in body.iter().flatten() {
        let Some(id) = request.id else { continue };
        let grant = Grant {
            kind: GrantKind::parse(request.kind.as_deref())?,
            id,
        };
        if !grants.contains(&grant) {
            grants.push(grant);
        }
    }
    Ok(grants)
}

/// What [`GrantKind`] is built from or answers with this crate's own types: its methods that read the
/// domain, kept here when the view moved to `vectispire_contracts`.
pub trait GrantKindExt: Sized {
    /// Trimmed and lowercased, then one of the three.
    fn parse(raw: Option<&str>) -> Result<Self, UnknownGrantKind>;
}

impl GrantKindExt for GrantKind {
    fn parse(raw: Option<&str>) -> Result<Self, UnknownGrantKind> {
        let normalized = raw.map(|k| vectispire_kernel::text::java_trim(k).to_lowercase());
        normalized
            .as_deref()
            .and_then(Self::from_wire)
            .ok_or_else(|| {
                UnknownGrantKind(
                    raw.map_or_else(|| "null".to_owned(), |k| k.chars().take(64).collect()),
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_grant_sent_back_reads_as_the_same_grant() {
        let grant = Grant {
            kind: GrantKind::Project,
            id: 7,
        };
        assert_eq!(
            requested(&[Some(GrantRequest::from(grant))]),
            Ok(vec![grant])
        );
        let listed = TargetGrant {
            kind: GrantKind::Container,
            id: 3,
            name: "nginx".into(),
        };
        assert_eq!(
            Grant::from(&listed),
            Grant {
                kind: GrantKind::Container,
                id: 3
            }
        );
    }

    #[test]
    fn kinds_are_read_trimmed_and_folded_and_refused_otherwise() {
        assert_eq!(
            GrantKind::parse(Some("Repository")),
            Ok(GrantKind::Repository)
        );
        assert_eq!(
            GrantKind::parse(Some(" container ")),
            Ok(GrantKind::Container)
        );
        assert_eq!(GrantKind::parse(Some("Project")), Ok(GrantKind::Project));
        assert_eq!(
            GrantKind::parse(Some("solution")).map_err(|e| e.to_string()),
            Err(
                "Unknown target kind \"solution\". Expected: repository, container, project."
                    .to_owned()
            )
        );
        assert_eq!(
            GrantKind::parse(None),
            Err(UnknownGrantKind("null".to_owned()))
        );
    }

    #[test]
    fn a_body_skips_holes_and_repeats_and_refuses_a_kindless_id() {
        let entry = |kind: Option<&str>, id: Option<i64>| {
            Some(GrantRequest {
                kind: kind.map(str::to_owned),
                id,
            })
        };
        let read = requested(&[
            None,
            entry(Some("repository"), Some(4)),
            entry(Some("folder"), None),
            entry(Some("REPOSITORY"), Some(4)),
            entry(Some("project"), Some(2)),
        ]);
        assert_eq!(
            read,
            Ok(vec![
                Grant {
                    kind: GrantKind::Repository,
                    id: 4
                },
                Grant {
                    kind: GrantKind::Project,
                    id: 2
                }
            ])
        );
        assert!(requested(&[entry(None, Some(2))]).is_err());
        assert!(requested(&[entry(Some("folder"), Some(2))]).is_err());
    }

    #[test]
    fn listed_by_the_kinds_text_then_id() {
        let mut grants = [
            Grant {
                kind: GrantKind::Repository,
                id: 1,
            },
            Grant {
                kind: GrantKind::Project,
                id: 9,
            },
            Grant {
                kind: GrantKind::Container,
                id: 3,
            },
        ];
        grants.sort_by(Grant::listing_order);
        assert_eq!(
            grants.map(|g| g.kind),
            [
                GrantKind::Container,
                GrantKind::Project,
                GrantKind::Repository
            ]
        );
    }
}
