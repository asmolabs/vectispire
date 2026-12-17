//! `GET /api/v1/audit-log/dossier.zip?from=&to=` — the audit dossier of a period (lot I §4): the exceptions and
//! their decisions, the standing rules, every triage decision of the period, the audit trail of the period with
//! the whole chain's verification, the targets' coverage and the scanner versions, under one signed manifest
//! (`vectispire_domain::audit_dossier`).
//!
//! **The audit trail's readers** — the governance readers and the audit reader (`Caller<AuditLogReader>`) — and
//! the whole estate for each of them, as the trail is: the dossier is what an auditor tests the exception control
//! on, and one narrowed to some targets would read as complete. A session only: an archive of every account's
//! actions is not a pipeline's to fetch with a key.
//!
//! **Signed as a scan's evidence is**: one key looked up once for the manifest's `signing_key_id` and its
//! signature. Audited `AUDIT_DOSSIER_EXPORTED` once the archive exists, with the manifest's SHA-256 — the entry
//! a SOC matches the file it later finds against.

use crate::auth::{AuditLogReader, Caller};
use crate::error::{ApiError, ApiResult};
use crate::extract::Params;
use crate::routes::audit;
use crate::signing::Store;
use crate::state::AppState;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::audit_dossier::{
    self as dossier, Coverage, Facts, InvalidPeriod, Part, Period,
};
use vectispire_domain::exceptions::ExceptionEntry;
use vectispire_domain::exceptions::ExceptionEntryExt;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::triage::Approval;
use vectispire_domain::triage_rules::TriageRuleView;
use vectispire_domain::visibility::Visibility;
use vectispire_kernel::digest::sha256_hex;
use vectispire_storage::{audit_dossier as store, exceptions, targets, triage_rules};

impl From<InvalidPeriod> for ApiError {
    fn from(error: InvalidPeriod) -> Self {
        Self::bad_request(error.to_string())
    }
}

#[derive(Debug, Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct DossierQuery {
    /// The first day of the period, `YYYY-MM-DD`, UTC.
    from: Option<String>,
    /// The last day of the period, included whole, `YYYY-MM-DD`, UTC.
    to: Option<String>,
}

fn part<T: serde::Serialize>(
    path: &'static str,
    description: &'static str,
    value: &T,
) -> ApiResult<Part> {
    Part::json(path, description, value).map_err(|e| ApiError::internal(&e))
}

/// Every exception standing now, newest first: the register read whole, a page at a time.
async fn exceptions_now(state: &AppState) -> ApiResult<Vec<ExceptionEntry>> {
    let names = targets::names(&state.db).await?;
    let now = state.clock.now();
    let mut entries = Vec::new();
    let mut offset = 0;
    loop {
        let limit = ListWindow::MAX_LIMIT;
        let window = ListWindow::new(i64::from(limit), offset)?;
        let page = exceptions::page(&state.db, &Visibility::Everything, window, &names).await?;
        let read = page.len();
        entries.extend(
            page.into_iter()
                .map(|(issue, history)| ExceptionEntry::of(issue, &history, now)),
        );
        if read < limit as usize {
            return Ok(entries);
        }
        offset += i64::from(limit);
    }
}

/// The rules alive at some moment of the period: proposed before it ended, and not ended before it began.
fn alive_in(rule: &TriageRuleView, period: &Period) -> bool {
    rule.proposed_at < period.until() && rule.ended_at.is_none_or(|ended| ended >= period.start())
}

/// `GET /api/v1/audit-log/dossier.zip`: the signed audit dossier of `from`..`to`, both days included.
pub(in crate::routes) async fn export(
    State(state): State<AppState>,
    caller: Caller<AuditLogReader>,
    Params(query): Params<DossierQuery>,
) -> ApiResult<Response> {
    let period = Period::parse(query.from.as_deref(), query.to.as_deref())?;
    let names = targets::names(&state.db).await?;

    let exceptions = exceptions_now(&state).await?;
    let mut rules: Vec<TriageRuleView> = triage_rules::all(&state.db)
        .await?
        .into_iter()
        .map(|rule| rule.view)
        .filter(|rule| alive_in(rule, &period))
        .collect();
    rules.sort_by_key(|rule| rule.id);
    let decisions = store::decisions(&state.db, &period, &names).await?;
    let (entries, verification) = audit::verified(&state).await?;
    let in_period = entries
        .into_iter()
        .filter(|entry| period.contains(entry.timestamp))
        .map(audit::view)
        .collect::<ApiResult<Vec<_>>>()?;
    // The hook for the coverage report (lot I §2): while it is not in this build, each target's last scans.
    let coverage = Coverage::of_last_scans(store::coverage(&state.db, &period, &names).await?);
    let versions = store::scanner_versions(&state.db, &period).await?;

    let approval = |kind: Approval| {
        exceptions
            .iter()
            .filter(|e| e.approval.as_deref() == Some(kind.wire_name()))
            .count()
    };
    let counts = json!({
        "exceptions": exceptions.len(),
        "exceptions_four_eyes": approval(Approval::FourEyes),
        "exceptions_legacy": approval(Approval::Legacy),
        "exceptions_pending": exceptions.iter().filter(|e| e.decision == "pending_approval").count(),
        "exceptions_by_rule": exceptions.iter().filter(|e| e.rule_id.is_some()).count(),
        "exceptions_lapsed": exceptions.iter().filter(|e| e.lapsed).count(),
        "triage_rules": rules.len(),
        "triage_decisions": decisions.len(),
        "audit_entries": in_period.len(),
        "targets": coverage.targets.len(),
        "targets_never_examined": coverage.never_examined,
        "targets_not_examined_in_period": coverage.not_examined_in_period,
    });
    let parts = vec![
        part(
            "exceptions.json",
            "Every exception standing when the dossier was taken — clearances and accepted risks, granted or waiting — with its justification, its author, its approver (never the author; legacy when granted before 2.1 recorded approvals), its dates and its expiry, lapsed ones flagged",
            &exceptions,
        )?,
        part(
            "triage_rules.json",
            "The standing triage rules alive in the period, with their proposer, approver, approval kind, review date and how each ended",
            &rules,
        )?,
        part(
            "triage_decisions.json",
            "Every triage decision of the period, oldest first: requests, approvals, refusals, reviews, expiries, reopenings and standing rules' decisions, with who decided",
            &decisions,
        )?,
        part(
            "audit_log.json",
            "The audit trail's entries of the period in chain order, each with its hash and its predecessor's",
            &in_period,
        )?,
        part(
            "audit_verification.json",
            "The verification of the whole audit trail when the dossier was taken, compared with the mirror when one is configured",
            &verification,
        )?,
        part(
            "coverage.json",
            "Each target's last scan and last completed scan, and its scans of the period: what was examined, and what never was",
            &coverage,
        )?,
        part(
            "scanner_versions.json",
            "The scanner versions and image digests the period's scans ran, from their evidence records, and the tools the findings seen in the period name",
            &versions,
        )?,
    ];

    let key = state
        .documents
        .signing
        .material(Store::from(&state))
        .await?;
    let key_id = key.key_id();
    let generated_by = caller.actor();
    let manifest = dossier::manifest(
        &Facts {
            period,
            generated_at: state.clock.now(),
            generated_by: &generated_by,
            product_version: crate::checklist_document::PRODUCT_VERSION,
            signing_key_id: &key_id,
            audit_chain: serde_json::to_value(&verification).map_err(|e| ApiError::internal(&e))?,
            counts,
            coverage_source: &coverage.source,
        },
        &parts,
    )
    .map_err(|e| ApiError::internal(&e))?;
    let signature = key.sign(&manifest);
    let sha256 = sha256_hex(&manifest);
    let content = tokio::task::spawn_blocking(move || dossier::zip(&manifest, &signature, &parts))
        .await
        .map_err(|e| ApiError::internal(&e))?;
    state
        .audit(caller.record(
            AuditOperation::AuditDossierExported,
            format!("{}..{}", period.from, period.to),
            format!(
                "Audit dossier downloaded, dossier.json SHA-256 {sha256}: {} to {}, {} exception(s), {} triage decision(s), {} audit entr(ies), chain {}, signed with key {key_id}.",
                period.from,
                period.to,
                exceptions.len(),
                decisions.len(),
                in_period.len(),
                if verification.intact { "intact" } else { "BROKEN" },
            ),
        ))
        .await;
    let file_name = dossier::file_name(&period);
    let mut response = (StatusCode::OK, content).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    let disposition = HeaderValue::from_str(&format!(
        "attachment; filename=\"{file_name}\"; filename*=UTF-8''{file_name}"
    ))
    .map_err(|e| ApiError::internal(&e))?;
    headers.insert(header::CONTENT_DISPOSITION, disposition);
    Ok(response)
}
