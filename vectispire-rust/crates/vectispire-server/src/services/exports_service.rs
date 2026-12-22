//! What the exported documents are built from — a target's backlog, a scan's findings, the estate's CVE
//! issues, a project's consolidated inventory — read for `routes::exports`, which turns them into SARIF,
//! CSV, CSAF, OpenVEX, CycloneDX and the posture PDF.
//!
//! **An export is the widest read in the API** — a whole backlog in one file, reached by guessing a
//! number. A target or a scan the caller may not see is refused exactly as an absent one (404); an
//! aggregate is read through the caller's visibility, never filtered after the read.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use std::collections::{BTreeSet, HashMap};
use vectispire_domain::compliance::summary::TargetPosture;
use vectispire_domain::exports::FindingRecord;
use vectispire_domain::exports::cyclonedx::{
    Analysis, ConsolidatedInventory, CycloneDxDocument, ProjectNotFound, VisibleScope,
};
use vectispire_domain::exports::exportable::{ExportableIssue, IssueRecord, SettledByRule};
use vectispire_domain::scan_view::ScanRecord;
use vectispire_domain::sla::RemediationSla;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::ids::ScanId;
use vectispire_storage::visibility::Allowance;
use vectispire_storage::{exports as store, scans, targets};

impl From<ProjectNotFound> for ApiError {
    fn from(refusal: ProjectNotFound) -> Self {
        Self::not_found(refusal.to_string())
    }
}

/// The name of a target the caller may see — refused in Java's order after the path's own refusals: the
/// visibility (404 "Target not found.", whether absent or hidden), then existence for a caller who sees
/// everything ("No repository with id 7.").
pub(crate) async fn target_name(
    state: &AppState,
    allowance: &Allowance,
    target: ScanTarget,
) -> ApiResult<String> {
    allowance.visibility.require(target)?;
    let names = targets::names(&state.db).await?;
    let id = target.id();
    let name = match target {
        ScanTarget::Repository(_) => names.repositories.get(&id),
        ScanTarget::Container(_) => names.containers.get(&id),
    };
    name.cloned().ok_or_else(|| {
        ApiError::not_found(format!("No {} with id {id}.", target.kind().wire_name()))
    })
}

async fn exportable(
    state: &AppState,
    target: ScanTarget,
    state_filter: Option<&str>,
) -> ApiResult<Vec<ExportableIssue>> {
    let records = store::target_issues(&state.db, target, state_filter).await?;
    let ids: Vec<i64> = records
        .iter()
        .filter_map(|record| record.triage_rule_id)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let rules = vectispire_storage::triage_rules::by_ids(&state.db, &ids).await?;
    Ok(records
        .iter()
        .map(|record| ExportableIssue {
            // The rule and its approver where a person would be named (decision 0050 §4).
            settled_by_rule: record
                .triage_rule_id
                .and_then(|id| rules.get(&id))
                .map(|rule| SettledByRule {
                    rule_id: rule.view.id,
                    approved_by: rule.view.approved_by.clone(),
                    approved_at: rule.view.approved_at,
                }),
            ..ExportableIssue::from(record)
        })
        .collect())
}

/// A visible target's name and its issues — every state, or the one `state_filter` names, compared as the
/// column compares.
pub(crate) async fn backlog(
    state: &AppState,
    allowance: &Allowance,
    target: ScanTarget,
    state_filter: Option<&str>,
) -> ApiResult<(String, Vec<ExportableIssue>)> {
    let name = target_name(state, allowance, target).await?;
    let issues = exportable(state, target, state_filter).await?;
    Ok((name, issues))
}

/// What a target's posture document says: its name, the verdict and the observation, the remediation
/// windows and the issues.
pub(crate) struct PostureExport {
    pub name: String,
    pub sla: RemediationSla,
    pub posture: TargetPosture,
    pub issues: Vec<ExportableIssue>,
}

/// A visible target's posture. The verdict is the one the security screen computes, narrowed to this
/// target: a second computation here would let the document and the screen disagree.
pub(crate) async fn posture(
    state: &AppState,
    allowance: &Allowance,
    target: ScanTarget,
    state_filter: Option<&str>,
) -> ApiResult<PostureExport> {
    let name = target_name(state, allowance, target).await?;
    let sla = vectispire_storage::issues::remediation_sla(&state.db).await?;
    let overview =
        vectispire_storage::compliance::overview(&state.db, &Visibility::only([target])).await?;
    let posture = vectispire_domain::compliance::summary::overview(&overview)?
        .into_iter()
        .find(|posture| posture.target == target)
        .ok_or_else(|| {
            ApiError::not_found(format!(
                "No {} with id {}.",
                target.kind().wire_name(),
                target.id()
            ))
        })?;
    let issues = exportable(state, target, state_filter).await?;
    Ok(PostureExport {
        name,
        sla,
        posture,
        issues,
    })
}

/// A scan and its findings, or "Scan not found." — absent and hidden alike: ids are sequential, and two
/// wordings would let a restricted reader enumerate every scan.
pub(crate) async fn scan(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
) -> ApiResult<(ScanRecord, Vec<FindingRecord>)> {
    let scan = scans::find(&state.db, ScanId(id))
        .await?
        .filter(|scan| allowance.visibility.permits_row(scan.target()))
        .ok_or_else(|| ApiError::not_found("Scan not found."))?;
    let findings = store::scan_findings(&state.db, id).await?;
    Ok((scan, findings))
}

/// A visible scan, its findings, and each CVE finding's analysis from the issue of the scan's target that
/// carries its identifier (`None`: no such issue).
pub(crate) async fn scan_analysed(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
) -> ApiResult<(
    ScanRecord,
    Vec<FindingRecord>,
    HashMap<String, Option<Analysis>>,
)> {
    let (scan, findings) = scan(state, allowance, id).await?;
    // One lookup per identifier, as Java asks per finding; the scan's target bounds what it may find.
    let mut analyses = HashMap::new();
    for finding in &findings {
        let Some(identifier) = finding.identifier.as_deref() else {
            continue;
        };
        if !vectispire_domain::exports::java::is_cve(Some(identifier))
            || analyses.contains_key(identifier)
        {
            continue;
        }
        let issue =
            store::issue_of_scan_target(&state.db, identifier, scan.repo_id, scan.container_id)
                .await?;
        analyses.insert(
            identifier.to_owned(),
            issue.as_ref().map(CycloneDxDocument::analysis_of),
        );
    }
    Ok((scan, findings, analyses))
}

/// The estate's CVE issues within what the caller may see — narrowed in the statement, before anything
/// is built.
pub(crate) async fn cves(state: &AppState, allowance: &Allowance) -> ApiResult<Vec<IssueRecord>> {
    Ok(store::cve_issues(&state.db, &allowance.visibility).await?)
}

/// A project as far as the caller sees it, its consolidated inventory — the newest completed scan of each
/// visible target, merged — and its CVE issues. "Project not found." for a project absent and for one the
/// caller sees nothing of.
pub(crate) async fn project(
    state: &AppState,
    allowance: &Allowance,
    id: i64,
) -> ApiResult<(VisibleScope, ConsolidatedInventory, Vec<IssueRecord>)> {
    let (name, filed) = match store::project(&state.db, id).await? {
        Some((name, filed)) => (Some(name), filed),
        None => (None, BTreeSet::new()),
    };
    let scope = VisibleScope::require(
        id,
        name,
        &filed,
        &allowance.visibility,
        allowance.granted_projects.contains(&id),
    )?;
    let newest = store::newest_completed(&state.db, &scope.targets).await?;
    let scans: Vec<i64> = newest.values().map(|scan| scan.scan_id).collect();
    let listed = store::components_of(&state.db, &scans).await?;
    let inventory = ConsolidatedInventory::of(&scope, &newest, &listed);
    let issues = store::cve_issues(&state.db, &scope.visibility()).await?;
    Ok((scope, inventory, issues))
}
