//! Integration API keys: what a key may do, and how far it sees (decision 0024) — Java's `ApiKeyScope`,
//! `ApiKeyAuthService.hasScope` and `restrictionOf`, and `VectispirePrincipal.attribution`.
//!
//! **A key acts for its account, never beyond it.** Its scopes say which routes it reaches (a route
//! states the one it accepts), its account's role still decides what it may do there, and its
//! restriction is *intersected* with the account's visibility: a narrow key held by a broad account
//! stays narrow.

use crate::target::{ScanTarget, TargetKind};
use crate::visibility::Visibility;
use std::collections::BTreeSet;
use vectispire_kernel::text::java_trim;
use vectispire_kernel::wire_enum;

wire_enum! {
    /// What a key is allowed to do. **Stored** (`t_api_key.scopes`, comma-separated), and named in a
    /// refusal ("This API key lacks the scan scope.").
    pub enum ApiKeyScope {
        Read => "read",
        Scan => "scan",
        Export => "export",
        SarifImport => "sarif_import",
        ReportImport => "report_import",
        /// Running scans as an agent: such a key is its agent's, never an account's.
        Agent => "agent",
    }
}

/// The scopes a stored key carries, read as `hasScope` reads the column: split on commas, each part
/// trimmed (`String.trim`), compared exactly — `READ` is no scope at all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scopes(BTreeSet<ApiKeyScope>);

impl Scopes {
    #[must_use]
    pub fn read(column: &str) -> Self {
        Self(
            column
                .split(',')
                .filter_map(|part| ApiKeyScope::from_wire(java_trim(part)))
                .collect(),
        )
    }

    #[must_use]
    pub fn contains(&self, scope: ApiKeyScope) -> bool {
        self.0.contains(&scope)
    }
}

/// The narrowing a key carries: everything when it names no target, the one target it names
/// otherwise — and **nothing** for a kind nobody wrote: a key nobody understands sees nothing, never
/// everything. **Half a restriction (a kind without an id, an id without a kind) sees nothing too**: Java
/// read it as no restriction, so a row damaged or written by hand widened a narrow key to the estate.
#[must_use]
pub fn restriction(target_kind: Option<&str>, target_id: Option<i64>) -> Visibility {
    match (target_kind, target_id) {
        (None, None) => Visibility::Everything,
        (Some(kind), Some(id)) => TargetKind::from_wire(kind)
            .map_or_else(Visibility::nothing, |kind| {
                Visibility::only([ScanTarget::of(kind, id)])
            }),
        (Some(_), None) | (None, Some(_)) => Visibility::nothing(),
    }
}

/// The width of the audit log's and the gate register's actor columns, in UTF-16 units.
const ACTOR_WIDTH: usize = 255;

/// Who a key's action is recorded under: `username (API key name)`. **A stored value** (the audit
/// actor, hashed into the chain; the verdict register's `decided_by`), cut as Java cuts it to the
/// column — the key's name gives way first, since the account is the authority.
#[must_use]
pub fn java_attribution(username: &str, key_name: &str) -> String {
    let units = |text: &str| text.encode_utf16().count();
    let full = format!("{username} (API key {key_name})");
    if units(&full) <= ACTOR_WIDTH {
        return full;
    }
    let without_name = format!("{username} (API key …)");
    if units(&without_name) <= ACTOR_WIDTH {
        let room = ACTOR_WIDTH - units(&without_name);
        return format!("{username} (API key {}…)", java_substring(key_name, room));
    }
    let room = ACTOR_WIDTH - units(" (API key …)");
    format!("{} (API key …)", java_substring(username, room))
}

/// `String.substring(0, units)`: the first `units` UTF-16 units. Java cuts a surrogate pair in half
/// there; a `String` cannot hold half a pair, so the pair is dropped whole — the one place this can
/// differ, on a name nobody types.
fn java_substring(value: &str, units: usize) -> &str {
    vectispire_kernel::text::truncate_utf16(value, units)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vectispire_kernel::ids::RepositoryId;

    #[test]
    fn scopes_are_read_as_has_scope_reads_them() {
        let scopes = Scopes::read(" read , scan,READ,export ,");
        assert!(scopes.contains(ApiKeyScope::Read));
        assert!(scopes.contains(ApiKeyScope::Scan));
        assert!(scopes.contains(ApiKeyScope::Export));
        assert!(!scopes.contains(ApiKeyScope::Agent));
        assert!(!Scopes::read("READ").contains(ApiKeyScope::Read));
    }

    #[test]
    fn a_restriction_names_one_target_or_nothing() {
        assert_eq!(restriction(None, None), Visibility::Everything);
        // Half a restriction is a narrow key whose target was lost: it sees nothing, never the estate.
        assert_eq!(restriction(Some("repository"), None), Visibility::nothing());
        assert_eq!(restriction(None, Some(4)), Visibility::nothing());
        assert_eq!(
            restriction(Some("repository"), Some(4)),
            Visibility::only([ScanTarget::Repository(RepositoryId(4))])
        );
        assert_eq!(restriction(Some("project"), Some(4)), Visibility::nothing());
    }

    #[test]
    fn the_key_name_gives_way_first() {
        assert_eq!(java_attribution("alice", "ci"), "alice (API key ci)");
        let long_name = "k".repeat(300);
        let cut = java_attribution("alice", &long_name);
        assert_eq!(cut.encode_utf16().count(), 255);
        assert!(cut.starts_with("alice (API key kkk") && cut.ends_with("k…)"));
        let long_user = "u".repeat(300);
        let cut = java_attribution(&long_user, "ci");
        assert_eq!(cut.encode_utf16().count(), 255);
        assert!(cut.ends_with("u (API key …)"));
    }
}
