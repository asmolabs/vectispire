//! `GET /api/v1/compliance/evidence-bundle.zip` — Java's `EvidenceVaultService` behind
//! `ComplianceController.exportEvidenceBundle`: **a CI/CD contract** (an export key archives it on a
//! schedule), the governance readers' — the archive carries the whole audit trail, which
//! `/api/v1/audit-log` reserves to them.
//!
//! **Within the caller's allowance**: every section is read through the caller's visibility. A credential
//! restricted to some targets takes its own archive — and the two sections that belong to no target (the
//! audit trail, the monthly verdicts) are **withheld and listed with their reason**, so the archive reads
//! as partial by design rather than broken. Audited `REPORT_EXPORTED` **before** the archive is built, as
//! Java does, which puts the export's own entry inside the trail it carries.
//!
//! What a client verifies is `manifest.json` — every entry's size and SHA-256, its byte form Java's (JVM-
//! proven) — and `manifest.json.sig`, signed by the instance's document key (`crate::signing`); each VEX
//! document carries its own detached signature. Section 15, the OWASP Top 10 grid, is computed when the
//! archive is built, over the caller's visibility, with each category's declaration.

use crate::auth::{Caller, ExportScope, GovernanceReader};
use crate::error::{ApiError, ApiResult};
use crate::routes::compliance;
use crate::signing::Store;
use crate::state::AppState;
use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use vectispire_domain::audit::AuditOperation;
use vectispire_domain::compliance::scope::ScopeViewExt;
use vectispire_domain::compliance::{SummaryScope, history, scope::ScopeView, soa};
use vectispire_domain::evidence_bundle::{
    self as bundle, ATTESTATIONS, AUDIT_LOG, AuditLine, Bundle, CoverageEvidence, OWASP_GRID,
    PROGRESSION, SectionCoverage, TimelinessEvidence, VERDICT_READ_CAP,
};
use vectispire_domain::exceptions::ExceptionEntryExt;
use vectispire_domain::exceptions::{ExceptionEntry, Register};
use vectispire_domain::exports::csaf::CsafDocument;
use vectispire_domain::exports::cyclonedx::{CycloneDxDocument, Produced};
use vectispire_domain::exports::openvex::OpenVexDocument;
use vectispire_domain::in_toto::{AttestedScan, InTotoStatement, NotAttestable};
use vectispire_domain::license_inventory::{self as inventory, LicenseSummary};
use vectispire_domain::license_policy;
use vectispire_domain::owasp::coverage::DeclaredGrid;
use vectispire_domain::owasp::coverage::DeclaredGridExt;
use vectispire_domain::paging::ListWindow;
use vectispire_domain::posture::trends::WindowDays;
use vectispire_domain::rule_set::Coverage;
use vectispire_domain::rule_set::CoverageExt;
use vectispire_domain::rules::read_files;
use vectispire_domain::sla::java_parse_int;
use vectispire_domain::target::ScanTarget;
use vectispire_domain::visibility::Visibility;
use vectispire_storage::visibility::Allowance;
use vectispire_storage::{
    attestation, audit, compliance as compliance_store, compliance_history, exceptions, exports,
    gate_register, issues, licenses, posture, rule_sets, scans, scorecard, settings, targets,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
/// `ExceptionsRegisterService.MAX_ENTRIES`.
const EXCEPTIONS: i64 = 500;

fn pretty<T: Serialize>(value: &T) -> ApiResult<Vec<u8>> {
    vectispire_kernel::jackson_json::to_jackson_pretty_vec(value)
        .map_err(|e| ApiError::internal(&e))
}

/// `evidence_retention_days`, its default when unreadable.
async fn retention_days(state: &AppState) -> ApiResult<i64> {
    Ok(settings::get(&state.db, "evidence_retention_days")
        .await?
        .as_deref()
        .and_then(java_parse_int)
        .unwrap_or(400))
}

/// `GET /api/v1/compliance/evidence-bundle.zip`.
pub(in crate::routes) async fn export(
    State(state): State<AppState>,
    caller: Caller<GovernanceReader, ExportScope>,
) -> ApiResult<Response> {
    let allowance = caller.allowance(&state).await?;
    state
        .audit(caller.record(
            AuditOperation::ReportExported,
            "evidence_vault",
            "Certified Audit Evidence Bundle exported",
        ))
        .await;
    let archive = build(&state, &allowance, &caller.actor()).await?;
    let mut response = archive.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"vectispire-audit-evidence-bundle.zip\""),
    );
    Ok(response)
}

/// The archive, every section in Java's order.
async fn build(state: &AppState, allowance: &Allowance, generated_by: &str) -> ApiResult<Vec<u8>> {
    let visible = &allowance.visibility;
    let whole = matches!(visible, Visibility::Everything);
    let store = Store::from(state);
    let now = state.clock.now();
    let mut bundle = Bundle::default();

    // 00 — a convenience, and said to be one: a key inside the bundle it verifies proves nothing.
    let public = state.documents.signing.active_public_pem(store).await?;
    bundle.add(
        "00_vectispire_public_key.pub",
        "Vectispire ECDSA P-256 public key, for convenience only: verify against a key obtained out of band (GET /api/v1/crypto/public-key.pub, or a pinned copy), never the one inside this bundle",
        public.into_bytes(),
    );

    // 01
    let summary = compliance::estate(state, visible)
        .await?
        .summary(SummaryScope::Estate);
    bundle.add(
        "01_compliance_frameworks.json",
        "Continuous compliance assessments for NIS 2, DORA, ISO 27001, PCI-DSS, and EU CRA",
        pretty(&summary)?,
    );

    // 02 — the whole trail, or withheld from a credential restricted to some targets.
    let entries = audit::all_in_chain_order(&state.db).await?;
    let chain = vectispire_domain::audit::verify_chain(
        &entries
            .iter()
            .map(audit::StoredEntry::verifiable)
            .collect::<Vec<_>>(),
    );
    let audit_entries = if whole {
        let lines = entries
            .iter()
            .map(|e| {
                Ok(AuditLine {
                    id: e.uuid()?,
                    description: e.description.clone(),
                    operation_type: e.operation_type.clone(),
                    resource_id: e.resource_id.clone(),
                    timestamp: e.timestamp,
                    user_id: e.user_id.clone(),
                    ip_address: e.ip_address.clone(),
                    user_agent: e.user_agent.clone(),
                    previous_hash: e.previous_hash.clone(),
                    entry_hash: e.entry_hash.clone(),
                    erased_by: e.erased_by.clone(),
                })
            })
            .collect::<Result<Vec<_>, vectispire_storage::StorageError>>()?;
        bundle.add(
            AUDIT_LOG,
            "Audit trail as a SHA-256 hash chain: tamper-evident, each entry carrying the previous one's hash",
            bundle::audit_lines(&lines).map_err(|e| ApiError::internal(&e))?,
        );
        Some(u64::try_from(lines.len()).unwrap_or(u64::MAX))
    } else {
        bundle.withhold(
            AUDIT_LOG,
            "The audit trail records every account's actions across the estate and belongs to no target; it is not included for a credential restricted to some targets.",
        );
        None
    };

    // 03 — the issues carrying a triage decision, as the backlog shows them.
    let ids = posture::triaged(&state.db, visible).await?;
    let mut triaged = Vec::with_capacity(ids.len());
    for chunk in ids.chunks(1_000) {
        let chunk: Vec<vectispire_kernel::ids::IssueId> = chunk
            .iter()
            .copied()
            .map(vectispire_kernel::ids::IssueId)
            .collect();
        triaged.extend(issues::find_all(&state.db, &chunk).await?);
    }
    bundle.add(
        "03_triage_and_exemptions.json",
        "Security triage, risk acceptance overrides, and false-positive justifications",
        pretty(&triaged)?,
    );

    // 04 — the twenty newest completed scans the caller may see.
    attestations(state, visible, &mut bundle).await?;

    // 05, 06 — the VEX documents and their detached signatures.
    let cves = exports::cve_issues(&state.db, visible).await?;
    let signed =
        |name: &'static str, description: &'static str, bytes: Vec<u8>| (name, description, bytes);
    for (name, description, bytes) in [
        signed(
            "05_openvex_advisory.json",
            "OpenVEX v0.2.0 Vulnerability Exploitability eXchange document (CRA / EO 14028)",
            pretty(&OpenVexDocument::aggregate(&cves, now))?,
        ),
        signed(
            "06_csaf_2_0_vex.json",
            "OASIS CSAF 2.0 Common Security Advisory Framework VEX document (ANSSI / BSI / CISA)",
            pretty(&CsafDocument::aggregate(&cves, now, Some(VERSION)))?,
        ),
    ] {
        sign_beside(state, &mut bundle, name, description, bytes).await?;
    }

    // 07 — the licence summary over what the caller sees.
    let rows = licenses::rows(&state.db, licenses::Scans::Visible(visible.clone())).await?;
    let (raws, _unreadable) =
        license_policy::entries(&rows.scans, &rows.components, &rows.findings);
    let policy = scorecard::license_policy(&state.db).await?;
    let names = licenses::target_names(&state.db).await?;
    let judged: Vec<_> = inventory::ordered(inventory::judged(raws, &policy, &names))
        .into_iter()
        .filter(|entry| visible.permits_row(entry.target()))
        .collect();
    bundle.add(
        "07_license_compliance.json",
        if whole {
            "Open Source License Inventory, Copyleft Risk Analysis, and Governance Policy"
        } else {
            "Open Source License Inventory and Copyleft Risk Analysis over the targets this credential is restricted to"
        },
        pretty(&LicenseSummary::from(judged.as_slice()))?,
    );

    // 08 — CycloneDX and its signature.
    let produced = Produced {
        serial: uuid::Uuid::new_v4(),
        at: now,
        tool_version: Some(VERSION),
    };
    sign_beside(
        state,
        &mut bundle,
        "08_cyclonedx_1_5_vex.json",
        "CycloneDX 1.5 Software Bill of Materials with BOM-Linked VEX analysis (OWASP)",
        pretty(&CycloneDxDocument::aggregate(&cves, produced))?,
    )
    .await?;

    // 09 — the gate's register: that the barrier ran, and refused. Narrowed in the query, before the cap: the
    // estate's newest verdicts filtered afterwards could leave a restricted reader with none of its own, and
    // call the section truncated for rows it never sees.
    let retention = retention_days(state).await?;
    let read = gate_register::verdicts(&state.db, visible, None, VERDICT_READ_CAP).await?;
    bundle.add(
        "09_gate_verdict_register.json",
        "Every answer the release gate returned: monthly continuity, totals, and each refusal in full (ISO 27001 clause 9.1)",
        pretty(&bundle::gate_evidence(&read, |t| visible.permits_row(t), whole, retention))?,
    );

    // 10 — what was argued away rather than fixed.
    let target_names = targets::names(&state.db).await?;
    let window = ListWindow::new(EXCEPTIONS, 0)?;
    let register = Register {
        entries: exceptions::page(&state.db, visible, window, &target_names)
            .await?
            .into_iter()
            .map(|(issue, history)| ExceptionEntry::of(issue, &history, now))
            .collect(),
        counts: exceptions::counts(&state.db, visible, now).await?,
        rules: crate::routes::exceptions::rule_exceptions(state, allowance).await?,
    };
    bundle.add(
        "10_exception_register.json",
        "Risk acceptances and dismissals with their author, justification, approver and expiry, lapsed ones flagged (ISO 27001 A.5.36, clause 6.1.3)",
        pretty(&register)?,
    );

    // 11 — deadlines met, by the tail and not the average.
    let window = WindowDays::parse(Some(i64::from(WindowDays::MAX)), WindowDays::MAX, 7)?;
    bundle.add(
        "11_remediation_timeliness.json",
        "Time to fix against each deadline: share within target, median, 90th percentile, overdue backlog and oldest open item (ISO 27001 clause 9.1, 10.1)",
        pretty(&TimelinessEvidence {
            coverage: SectionCoverage::of(whole, false, ""),
            window_days: window.get(),
            distribution: crate::routes::posture::distribution_of(state, visible, window).await?,
        })?,
    );

    // 12 — what the analysis was able to find.
    let active = match rule_sets::active(&state.db).await? {
        Some(set) => read_files(&set.files)
            .ok_or_else(|| ApiError::internal(&format!("rule set {} is unreadable", set.id)))?,
        None => Vec::new(),
    };
    let scope_rows = compliance_store::scope(&state.db, visible).await?;
    let scope = ScopeView::of(
        scope_rows.statement,
        scope_rows.declared_assets,
        &scope_rows.in_scope,
        &scope_rows.last_scans,
        i64::from(scope_rows.freshness_days),
        now,
    );
    bundle.add(
        "12_control_coverage.json",
        "Which languages the installed rules reach, and the freshness window applied to section 01 — what a zero finding count does and does not mean (ISO 27001 A.8.28)",
        pretty(&CoverageEvidence {
            freshness_days: scope_rows.freshness_days,
            rule_coverage: Coverage::assess(&active, &rule_sets::purl_types(&state.db).await?),
            scope_statement: scope.statement,
            scope_coverage: scope.coverage,
        })?,
    );

    // 13 — what was claimed, against what was measured.
    let declared = compliance_store::declarations(&state.db).await?;
    let statements: Vec<soa::SoaStatement> = summary
        .evaluations
        .iter()
        .map(|evaluation| soa::reconcile(evaluation, &declared, now))
        .collect();
    bundle.add(
        "13_statement_of_applicability.json",
        "Declaration of applicability per framework, each control reconciled against its measured status (ISO 27001 clause 6.1.3 d)",
        pretty(&statements)?,
    );

    // 14 — whether the management system is getting better: stored for the whole estate only.
    if whole {
        let progression = history::history(&compliance_history::snapshots(&state.db).await?);
        bundle.add(
            PROGRESSION,
            "Each framework's verdict month by month, with the estate that produced it and what plausibly moved it (ISO 27001 clause 9.3)",
            pretty(&progression)?,
        );
    } else {
        bundle.withhold(
            PROGRESSION,
            "The monthly verdicts are stored for the whole estate and cannot be narrowed to targets; they are not included for a credential restricted to some targets.",
        );
    }

    // 15 — what the rules measured, beside what was declared: narrowed like 07 and 13, computed when the
    // archive is built and said so; the declarations carry their own dates.
    let (owasp_grid, unplaced) = crate::owasp::grid(state, visible).await?;
    bundle.add(
        OWASP_GRID,
        if whole {
            "OWASP Top 10:2021 coverage by rule at the time of export, each category with why it reads what it reads and the organisation's declaration about it"
        } else {
            "OWASP Top 10:2021 coverage by rule at the time of export over the targets this credential is restricted to, each category with why and its declaration"
        },
        pretty(&DeclaredGrid::of(owasp_grid, &declared, None, unplaced))?,
    );

    // 16 — the chain's heads stamped by the time-stamping authority, with their tokens: what lets the offline
    // verifier (`vectispire-verify`) see the newest entries deleted, or the chain rewritten, after a stamp.
    // Withheld with section 02, whose log they are held against.
    if whole {
        let anchors = crate::audit_anchoring::document(&state.db).await?;
        bundle.add(
            vectispire_domain::audit_anchor::SECTION,
            "The audit chain's heads time-stamped by an RFC 3161 authority, each with its token: verify them against the authority's certificate, pinned (vectispire-verify --tsa-cert)",
            pretty(&anchors)?,
        );
    } else {
        bundle.withhold(
            vectispire_domain::audit_anchor::SECTION,
            "The anchors are held against the audit trail, which is not included for a credential restricted to some targets.",
        );
    }

    let manifest = pretty(&bundle.manifest(
        now,
        Some(generated_by),
        chain.broken.is_none(),
        audit_entries,
    ))?;
    let (signature, _key) = state.documents.signing.sign(store, &manifest).await?;
    Ok(bundle.zip(&manifest, &signature))
}

/// A document and its detached signature, `<name>.sig`.
async fn sign_beside(
    state: &AppState,
    bundle: &mut Bundle,
    name: &'static str,
    description: &'static str,
    bytes: Vec<u8>,
) -> ApiResult<()> {
    let (signature, _key) = state
        .documents
        .signing
        .sign(Store::from(state), &bytes)
        .await?;
    bundle.add(name, description, bytes);
    let what = match name {
        "05_openvex_advisory.json" => "Cosign detached ECDSA signature for OpenVEX advisory",
        "06_csaf_2_0_vex.json" => "Cosign detached ECDSA signature for CSAF 2.0 advisory",
        _ => "Cosign detached ECDSA signature for CycloneDX 1.5 SBOM/VEX",
    };
    bundle.add(format!("{name}.sig"), what, signature.into_bytes());
    Ok(())
}

/// Section 04: each of the twenty newest completed scans the caller may see — its in-toto statement and
/// its signed DSSE envelope, or a note saying why it carries none. A refusal is written, never swallowed.
async fn attestations(
    state: &AppState,
    visible: &Visibility,
    bundle: &mut Bundle,
) -> ApiResult<()> {
    let chosen: Vec<(i64, Option<ScanTarget>)> = posture::completed_scans_newest_first(&state.db)
        .await?
        .into_iter()
        .filter(|(_, target)| visible.permits_row(*target))
        .take(ATTESTATIONS)
        .collect();
    for (id, target) in chosen {
        let Some(scan) = scans::find(&state.db, vectispire_kernel::ids::ScanId(id)).await? else {
            continue;
        };
        let target_name = match target {
            Some(target) => attestation::target_name(&state.db, target)
                .await?
                .unwrap_or_else(|| match target {
                    ScanTarget::Repository(r) => format!("repository-{}", r.0),
                    ScanTarget::Container(c) => format!("container-{}", c.0),
                }),
            None => String::new(),
        };
        let sbom = scans::sbom(&state.db, vectispire_kernel::ids::ScanId(id)).await?;
        let attested = AttestedScan {
            id,
            status: scan.status.clone(),
            target_kind: target.map(|t| t.kind().wire_name()),
            target_name,
            branch: &scan.branch,
            created_at: scan.created_at,
            sbom: sbom.as_deref(),
        };
        let statement = match target {
            Some(target) => {
                match InTotoStatement::of(&attested, Some(VERSION), None, Default::default()) {
                    Err(refused) => Err(refused),
                    Ok(_) => {
                        let next =
                            attestation::next_completed_after(&state.db, target, scan.created_at)
                                .await?;
                        let verdict =
                            attestation::last_verdict(&state.db, target, scan.created_at, next)
                                .await?;
                        let findings = attestation::finding_counts(&state.db, id).await?;
                        InTotoStatement::of(&attested, Some(VERSION), verdict.as_ref(), findings)
                    }
                }
            }
            None => Err(NotAttestable::NoTarget(id)),
        };
        match statement {
            Ok(statement) => {
                let bytes = pretty(&statement)?;
                let envelope = state
                    .documents
                    .signing
                    .dsse(Store::from(state), IN_TOTO_PAYLOAD_TYPE, &bytes)
                    .await?;
                bundle.add(
                    format!("04_attestations/scan_{id}_in_toto.json"),
                    format!("in-toto v0.1 supply chain provenance and gate verdict for scan {id}"),
                    bytes,
                );
                bundle.add(
                    format!("04_attestations/scan_{id}_in_toto.dsse.json"),
                    format!("Signed DSSE envelope for scan {id}"),
                    pretty(&envelope)?,
                );
            }
            Err(refused) => bundle.add(
                format!("04_attestations/scan_{id}_not_attested.txt"),
                format!("Why scan {id} carries no attestation"),
                refused.to_string().into_bytes(),
            ),
        }
    }
    Ok(())
}
