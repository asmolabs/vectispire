//! Choosing which of a discovery's repositories to import, seeing what the import would do, and planning it
//! (decision 0037 §4–5) — Java's `SelectionFilter`, `ImportMapping`, `ImportSkip`, `ForgeSelectionService`,
//! `ImportPlanner` and the wire types of `ForgeImports`.
//!
//! **The selection is a set of forge ids** the screen holds and sends with each gesture: what is imported is
//! what was ticked, never what a filter matches at import time. **One planner for the preview and the
//! import**: the preview shows the plan and writes nothing; the import plans again inside its transaction and
//! applies that plan, so whatever became a target in between is skipped and replaying an import creates
//! nothing. **"Already present" is the repository form's rule**: the identity of the repository's HTTPS or SSH
//! clone URL equals an existing target's, whatever its branch and sub-path.
//!
//! **Unknown is never judged — either way**: a filter that hides keeps a repository it cannot judge, one that
//! requires leaves it out, and either way the repository is counted against that filter as unjudged.

mod filter;
mod mapping;
mod plan;
mod rows;
#[cfg(test)]
mod tests;

use super::FormRefusal;
use vectispire_kernel::text::java_trim;

pub use vectispire_contracts::forges::selection::{
    CredentialChoice, CredentialUse, ForgeCandidate, ForgeCandidatePage, ForgeCredentialView,
    ForgeFirstScans, ForgeHostCredential, ForgeImportPreview, ForgeImportResult,
    ForgeImportedTarget, ForgePlannedTarget, ForgeProjectPlan, ForgeRefusedImport, ForgeSelection,
    ForgeSkippedImport, ForgeSolutionPlan, ImportRequest, ImportSchedule, ImportSkip, Judged,
    MappingRule, SelectionChange, SelectionFilters,
};

pub use filter::{SelectionFilter, Shown, path_matches};
pub use mapping::{ImportMapping, PLACE_NAME_LENGTH, Placement};
pub use plan::{
    ImportScheduleExt, MAX_IMPORT, Plan, PlanEstate, PlanInputs, PlannedTarget,
    applied_description, plan, refuse_if_any_refused, targets_to_read,
};
pub use rows::{MAX_SELECTION, Operation, Row, candidates, forge_ids, identities_of, rows, select};

pub(super) fn refused<T>(sentence: impl Into<String>) -> Result<T, FormRefusal> {
    Err(FormRefusal(sentence.into()))
}

/// `BoundedText.optional`: trimmed, blank as absent, within the column.
pub(super) fn optional(
    raw: Option<&str>,
    max: usize,
    what: &str,
) -> Result<Option<String>, FormRefusal> {
    let trimmed = java_trim(raw.unwrap_or_default());
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.encode_utf16().count() > max {
        return refused(format!("{what} is longer than {max} characters."));
    }
    Ok(Some(trimmed.to_owned()))
}

pub(super) fn without_slashes(value: &str) -> String {
    value.trim().trim_matches('/').to_owned()
}
