//! A target's issues, complete — what `routes::issue_reports` builds its CSV and its PDF from: the tool, the
//! description, the remediation and the whole triage history of each issue (`exports::complete`).
//!
//! **Refused as the other exports are**: a target the caller may not see answers as an absent one (404),
//! before anything of it is read. The remediation is this product's own, never a model's — an export does not
//! call a model once per issue.

use crate::error::ApiResult;
use crate::exports_service;
use crate::state::AppState;
use vectispire_domain::advisor::AdviceLanguage;
use vectispire_domain::exports::complete::CompleteIssue;
use vectispire_domain::exports::java::present;
use vectispire_domain::target::ScanTarget;
use vectispire_storage::issues;
use vectispire_storage::visibility::Allowance;

/// The target's name and its issues — `state_filter`: `open`, `resolved`, or `all`/absent for every one —
/// each with its decisions and its remediation in `language`. The visibility first
/// ([`exports_service::target_name`]): nothing of a hidden target is read.
pub(crate) async fn complete(
    state: &AppState,
    allowance: &Allowance,
    target: ScanTarget,
    state_filter: Option<&str>,
    language: AdviceLanguage,
) -> ApiResult<(String, Vec<CompleteIssue>)> {
    let name = exports_service::target_name(state, allowance, target).await?;
    let filter = present(state_filter).filter(|s| *s != "all");
    let found = issues::of_target(&state.db, target, filter).await?;
    let ids: Vec<i64> = found.iter().map(|issue| issue.id).collect();
    let mut decisions = issues::decisions_of(&state.db, &ids).await?;
    let issues = found
        .into_iter()
        .map(|issue| {
            let made = decisions.remove(&issue.id).unwrap_or_default();
            CompleteIssue::of(issue, made, language)
        })
        .collect();
    Ok((name, issues))
}
