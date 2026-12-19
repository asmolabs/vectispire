//! "Can I release?": the wire side's, named here for the crates above, with the rules read off a resolved policy.

pub use vectispire_contracts::posture::release::{ReleaseCheck, ReleaseRules};

use crate::gate::ResolvedPolicy;

/// The rules a resolved policy applies, as a developer reads them.
#[must_use]
pub fn rules_of(resolved: &ResolvedPolicy) -> ReleaseRules {
    let policy = resolved.policy;
    ReleaseRules {
        fail_on_severity: policy.fail_on_severity.map(|s| s.wire_name().to_owned()),
        fail_on_kev: policy.fail_on_kev,
        fixable_only: policy.fixable_only,
        include_triaged: policy.include_triaged,
        include_ai_review: policy.include_ai_review,
        include_plugins: policy.include_plugins,
        fail_on_uncovered_languages: policy.fail_on_uncovered_languages,
    }
}
