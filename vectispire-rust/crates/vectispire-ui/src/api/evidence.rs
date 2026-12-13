//! The documents an auditor takes away and the evidence screens' reads: a scan's five documents, a repository's
//! history as PDF, a target's posture, VEX and CSAF, the estate's report and aggregates, the evidence bundle,
//! the signature check, the certified scope and the gate's register.
//!
//! **Every path is written whole**, so the test that checks every path the interface names against the router
//! reads it (`every_api_path_the_interface_names_is_served`). **Every document is read with the session's token
//! in a header** ([`Api::bytes`]) and handed to the browser as a file: a link to the route would carry no session,
//! and a token in a URL ends in a proxy's log.

use super::{Api, ApiResult, Checked, encoded};
use crate::session::Bearer;
use serde::{Deserialize, Serialize};
use vectispire_domain::compliance::scope::{ScopeMembership, ScopeView};
use vectispire_domain::scan_view::{LatestSbom, ScanSummary};
use vectispire_domain::signing::{CosignCliHelper, VerifyResponse};
use vectispire_domain::target::ScanTarget;
use vectispire_kernel::instant::Instant;

/// A document a screen offers to save: what its button says is the screen's, where it is read and the name it
/// is saved under are this module's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    pub path: String,
    pub file: String,
}

/// One scan's documents. The file names are Angular's (`scan-detail.ts`, `history.ts`), so a document saved
/// from either interface keeps its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanExport {
    /// The SBOM as the cataloguer wrote it.
    Sbom,
    /// The components in CycloneDX with their VEX analysis.
    CycloneDx,
    /// The in-toto statement of what produced the result.
    Attestation,
    /// The findings as a CSAF 2.0 advisory.
    Csaf,
    /// The findings' VEX statements as OpenVEX.
    OpenVex,
}

impl ScanExport {
    /// The scan page's four, in Angular's order. OpenVEX is the history's, beside each completed scan.
    pub const PAGE: [Self; 4] = [Self::Sbom, Self::Attestation, Self::Csaf, Self::CycloneDx];

    #[must_use]
    pub fn document(self, scan: i64) -> Document {
        let (path, file) = match self {
            Self::Sbom => (
                format!("/api/v1/scans/{scan}/sbom"),
                format!("vectispire-scan-{scan}.sbom.json"),
            ),
            Self::CycloneDx => (
                format!("/api/v1/cyclonedx/scans/{scan}/cyclonedx-vex.json"),
                format!("vectispire-scan-{scan}.cyclonedx-vex.json"),
            ),
            Self::Attestation => (
                format!("/api/v1/attestations/scans/{scan}"),
                format!("vectispire-scan-{scan}.attestation.json"),
            ),
            Self::Csaf => (
                format!("/api/v1/csaf/scans/{scan}/csaf.json"),
                format!("vectispire-scan-{scan}.csaf.json"),
            ),
            Self::OpenVex => (
                format!("/api/v1/vex/scans/{scan}/openvex.json"),
                format!("scan-{scan}-openvex.json"),
            ),
        };
        Document { path, file }
    }
}

/// A repository's triage history as a PDF, named as its CSV is.
#[must_use]
pub fn history_pdf(repository: i64) -> Document {
    Document {
        path: format!("/api/v1/history/repositories/{repository}/export.pdf"),
        file: format!("vectispire-history-{repository}.pdf"),
    }
}

/// A target's three documents beside its complete exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetDocument {
    /// The posture as a person reads it — the verdict, the policy, the backlog — of the issues in `state`.
    PosturePdf,
    /// The triage decisions as OpenVEX.
    Vex,
    /// The triage decisions as CSAF 2.0 (VEX profile).
    Csaf,
}

impl TargetDocument {
    pub const ALL: [Self; 3] = [Self::PosturePdf, Self::Vex, Self::Csaf];

    /// `state` (`all`, `open`, `resolved`) is the posture's alone: the two VEX documents state every decision,
    /// and a filtered VEX would say nothing of what it left out. The names are the server's own.
    #[must_use]
    pub fn document(self, target: ScanTarget, state: &str) -> Document {
        let (kind, id) = (target.kind().wire_name(), target.id());
        let (path, extension) = match self {
            Self::PosturePdf => (
                format!(
                    "/api/v1/targets/{kind}/{id}/posture.pdf?state={}",
                    encoded(state)
                ),
                "posture.pdf",
            ),
            Self::Vex => (format!("/api/v1/targets/{kind}/{id}/vex"), "openvex.json"),
            Self::Csaf => (
                format!("/api/v1/targets/{kind}/{id}/issues.csaf.json"),
                "csaf.json",
            ),
        };
        Document {
            path,
            file: format!("vectispire-{kind}-{id}.{extension}"),
        }
    }
}

/// The estate's documents on the compliance screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstateExport {
    /// The executive report of the summary shown — the estate's, or the chosen target's.
    CompliancePdf,
    OpenVex,
    Csaf,
    CycloneDx,
    /// The signed zip of every proof the governance readers hand an auditor.
    EvidenceBundle,
}

impl EstateExport {
    /// What every reader is offered; the bundle is the governance readers' ([`super::super::pages`] decides).
    pub const READ: [Self; 4] = [
        Self::CompliancePdf,
        Self::OpenVex,
        Self::Csaf,
        Self::CycloneDx,
    ];

    /// `target` (`repo:12`, `container:3`) narrows the report as it narrows the summary; the aggregates and the
    /// bundle are the estate's whatever is chosen, as the server builds them.
    #[must_use]
    pub fn document(self, target: Option<&str>) -> Document {
        let (path, file) = match self {
            Self::CompliancePdf => match target {
                Some(target) => (
                    format!("/api/v1/compliance/export.pdf?targetId={}", encoded(target)),
                    format!("vectispire-compliance-{}.pdf", target.replace(':', "-")),
                ),
                None => (
                    "/api/v1/compliance/export.pdf".to_owned(),
                    "vectispire-compliance-report.pdf".to_owned(),
                ),
            },
            Self::OpenVex => (
                "/api/v1/vex/aggregate.json".to_owned(),
                "vectispire-aggregate-openvex.json".to_owned(),
            ),
            Self::Csaf => (
                "/api/v1/csaf/aggregate.json".to_owned(),
                "vectispire-aggregate-csaf.json".to_owned(),
            ),
            Self::CycloneDx => (
                "/api/v1/cyclonedx/aggregate.json".to_owned(),
                "vectispire-aggregate-cyclonedx-vex.json".to_owned(),
            ),
            Self::EvidenceBundle => (
                "/api/v1/compliance/evidence-bundle.zip".to_owned(),
                "vectispire-audit-evidence-bundle.zip".to_owned(),
            ),
        };
        Document { path, file }
    }
}

/// The platform's active public key: served to anybody, signed in or not, so a plain link is the right door —
/// it carries no session because it needs none.
pub const PUBLIC_KEY: &str = "/api/v1/crypto/public-key.pub";

/// `POST /api/v1/crypto/verify`'s body, as the domain reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyBody {
    pub payload: String,
    pub signature: String,
    /// `None`: checked against the platform's own keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
}

/// The severity counts of a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
pub struct VerdictCounts {
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
}

/// One verdict as the register lists it — `gate_register::RegisteredVerdict` read back: the domain's names its
/// kind with a `&'static str`, which only serialises. `render_evidence.rs` reads the domain's own output into
/// this, so the two cannot drift apart unseen.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Verdict {
    pub id: String,
    pub target_kind: Option<String>,
    pub target_id: Option<i64>,
    pub target_name: Option<String>,
    pub passed: bool,
    pub evaluated: i32,
    pub violations: i32,
    pub counts_by_severity: VerdictCounts,
    pub fail_on_severity: Option<String>,
    pub policy_source: String,
    pub policy_version: Option<i64>,
    pub relaxations_ignored: bool,
    pub decided_at: Instant,
    pub decided_by: Option<String>,
}

/// One page of the register: its rows, what **this page** counted, and where the next starts.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct VerdictPage {
    pub verdicts: Vec<Verdict>,
    pub passed: i64,
    pub refused: i64,
    pub next_cursor: Option<String>,
}

/// The register's page size: Angular's.
pub const VERDICT_PAGE: u32 = 200;

/// The register's path: the first page without a cursor, the next ones from the cursor the last answered.
#[must_use]
pub fn verdicts_path(limit: u32, cursor: Option<&str>) -> String {
    match cursor {
        Some(cursor) => format!(
            "/api/v1/gate/verdicts?limit={limit}&cursor={}",
            encoded(cursor)
        ),
        None => format!("/api/v1/gate/verdicts?limit={limit}"),
    }
}

/// How many completed scans of an image are read, newest first, to find one carrying an SBOM — Angular's
/// bound for a repository before the server answered it in one request. Past it the dialog says that none of
/// those carried one, which stays true.
pub const IMAGE_SBOM_PROBES: usize = 5;

/// An image's latest SBOM, from scans already read: `probed` holds the completed scans examined, newest first,
/// each with whether it carries an SBOM — the rule the repositories' route applies on the server
/// (`LatestSbom::of`).
#[must_use]
pub fn latest_of(probed: &[(ScanSummary, bool)]) -> LatestSbom {
    let source = probed.iter().find(|(_, has)| *has).map(|(scan, _)| scan);
    let newer_without_sbom = match (probed.first(), source) {
        (Some((newest, _)), Some(found)) if newest.id != found.id => Some(newest.clone()),
        _ => None,
    };
    LatestSbom {
        scan: source.cloned(),
        newer_without_sbom,
        completed_examined: i64::try_from(probed.len()).unwrap_or(i64::MAX),
    }
}

impl Api {
    /// A document, read with the session and answered as bytes — or the refusal, read.
    pub async fn document(&self, token: &Bearer, document: &Document) -> Checked<Vec<u8>> {
        self.bytes(&document.path, token).await
    }

    /// The signature checked by the server: against the platform's keys, or the key given.
    pub async fn verify_signature(
        &self,
        token: &Bearer,
        body: &VerifyBody,
    ) -> ApiResult<VerifyResponse> {
        self.post("/api/v1/crypto/verify", body, Some(token)).await
    }

    /// The cosign and openssl commands that check the same signature outside Vectispire.
    pub async fn cosign_helper(&self, token: &Bearer) -> ApiResult<CosignCliHelper> {
        self.get("/api/v1/crypto/cosign-cli-helper", token).await
    }

    pub async fn certified_scope(&self, token: &Bearer) -> ApiResult<ScopeView> {
        self.get("/api/v1/compliance/scope", token).await
    }

    /// A target in or out of the scope — answered with the scope as it now stands.
    pub async fn set_in_scope(
        &self,
        token: &Bearer,
        target: ScanTarget,
        in_scope: bool,
    ) -> ApiResult<ScopeView> {
        let id = target.id();
        let path = match target {
            ScanTarget::Repository(_) => format!("/api/v1/compliance/scope/repositories/{id}"),
            ScanTarget::Container(_) => format!("/api/v1/compliance/scope/containers/{id}"),
        };
        self.put(&path, &ScopeMembership { in_scope }, token).await
    }

    pub async fn gate_verdicts(
        &self,
        token: &Bearer,
        cursor: Option<&str>,
    ) -> ApiResult<VerdictPage> {
        self.get(&verdicts_path(VERDICT_PAGE, cursor), token).await
    }

    /// An image's latest SBOM: its newest scans, then the completed ones' details one by one until one
    /// carries an SBOM, [`IMAGE_SBOM_PROBES`] at most. The server answers this for a repository in one request;
    /// for an image no route does, and a scan's summary does not say whether it carries one.
    pub async fn image_latest_sbom(&self, token: &Bearer, container: i64) -> ApiResult<LatestSbom> {
        let history: Vec<ScanSummary> = self
            .get(
                &format!("/api/v1/scans?container_id={container}&limit=50"),
                token,
            )
            .await?;
        let mut probed = Vec::new();
        for scan in history
            .into_iter()
            .filter(|scan| scan.status.as_str() == "completed")
            .take(IMAGE_SBOM_PROBES)
        {
            let has = self.scan(token, scan.id).await?.has_sbom;
            probed.push((scan, has));
            if has {
                break;
            }
        }
        Ok(latest_of(&probed))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::{
        Document, EstateExport, ScanExport, TargetDocument, VerifyBody, history_pdf, latest_of,
        verdicts_path,
    };
    use serde_json::json;
    use vectispire_domain::scan_view::ScanSummary;
    use vectispire_domain::target::ScanTarget;
    use vectispire_kernel::ids::{ContainerId, RepositoryId};

    fn doc(path: &str, file: &str) -> Document {
        Document {
            path: path.to_owned(),
            file: file.to_owned(),
        }
    }

    /// Each of a scan's documents on its own route, saved under Angular's name.
    #[test]
    fn a_scan_s_documents_are_read_where_the_router_serves_them() {
        assert_eq!(
            ScanExport::Sbom.document(42),
            doc("/api/v1/scans/42/sbom", "vectispire-scan-42.sbom.json")
        );
        assert_eq!(
            ScanExport::CycloneDx.document(42),
            doc(
                "/api/v1/cyclonedx/scans/42/cyclonedx-vex.json",
                "vectispire-scan-42.cyclonedx-vex.json"
            )
        );
        assert_eq!(
            ScanExport::Attestation.document(42),
            doc(
                "/api/v1/attestations/scans/42",
                "vectispire-scan-42.attestation.json"
            )
        );
        assert_eq!(
            ScanExport::Csaf.document(42),
            doc(
                "/api/v1/csaf/scans/42/csaf.json",
                "vectispire-scan-42.csaf.json"
            )
        );
        assert_eq!(
            ScanExport::OpenVex.document(42),
            doc("/api/v1/vex/scans/42/openvex.json", "scan-42-openvex.json")
        );
        // The page's four, OpenVEX left to the history.
        assert!(!ScanExport::PAGE.contains(&ScanExport::OpenVex));
        assert_eq!(
            history_pdf(7),
            doc(
                "/api/v1/history/repositories/7/export.pdf",
                "vectispire-history-7.pdf"
            )
        );
    }

    /// The posture alone takes the state; the VEX documents state every decision, for either kind of target.
    #[test]
    fn a_target_s_documents_name_its_kind_and_only_the_posture_takes_the_state() {
        let repository = ScanTarget::Repository(RepositoryId(3));
        let image = ScanTarget::Container(ContainerId(9));
        assert_eq!(
            TargetDocument::PosturePdf.document(repository, "open"),
            doc(
                "/api/v1/targets/repository/3/posture.pdf?state=open",
                "vectispire-repository-3.posture.pdf"
            )
        );
        assert_eq!(
            TargetDocument::Vex.document(image, "open"),
            doc(
                "/api/v1/targets/container/9/vex",
                "vectispire-container-9.openvex.json"
            )
        );
        assert_eq!(
            TargetDocument::Csaf.document(image, "resolved"),
            doc(
                "/api/v1/targets/container/9/issues.csaf.json",
                "vectispire-container-9.csaf.json"
            )
        );
    }

    /// The report narrows to the target chosen, its value encoded; the aggregates and the bundle never do.
    #[test]
    fn the_report_follows_the_scope_and_the_aggregates_are_the_estate_s() {
        assert_eq!(
            EstateExport::CompliancePdf.document(None),
            doc(
                "/api/v1/compliance/export.pdf",
                "vectispire-compliance-report.pdf"
            )
        );
        assert_eq!(
            EstateExport::CompliancePdf.document(Some("repo:12")),
            doc(
                "/api/v1/compliance/export.pdf?targetId=repo%3A12",
                "vectispire-compliance-repo-12.pdf"
            )
        );
        for (export, path) in [
            (EstateExport::OpenVex, "/api/v1/vex/aggregate.json"),
            (EstateExport::Csaf, "/api/v1/csaf/aggregate.json"),
            (EstateExport::CycloneDx, "/api/v1/cyclonedx/aggregate.json"),
            (
                EstateExport::EvidenceBundle,
                "/api/v1/compliance/evidence-bundle.zip",
            ),
        ] {
            assert_eq!(export.document(Some("repo:12")).path, path);
            assert_eq!(export.document(None), export.document(Some("repo:12")));
        }
        assert!(!EstateExport::READ.contains(&EstateExport::EvidenceBundle));
    }

    /// The cursor is the server's opaque text: encoded, so a `+` or a `/` in it reaches the server as written.
    #[test]
    fn the_register_s_cursor_is_sent_encoded() {
        assert_eq!(verdicts_path(200, None), "/api/v1/gate/verdicts?limit=200");
        assert_eq!(
            verdicts_path(200, Some("a+b/c=")),
            "/api/v1/gate/verdicts?limit=200&cursor=a%2Bb%2Fc%3D"
        );
    }

    /// No key: the member is left out, and the server checks against the platform's own keys.
    #[test]
    fn the_verification_sends_a_key_only_when_one_is_given() {
        let body = |key: Option<&str>| {
            serde_json::to_value(VerifyBody {
                payload: "{}".to_owned(),
                signature: "c2ln".to_owned(),
                public_key: key.map(str::to_owned),
            })
            .expect("body")
        };
        assert_eq!(body(None), json!({"payload": "{}", "signature": "c2ln"}));
        assert_eq!(body(Some("PEM"))["publicKey"], "PEM");
    }

    fn scan(id: i64) -> ScanSummary {
        serde_json::from_value(json!({"id": id, "status": "completed", "branch": "main",
            "createdAt": "2026-11-27T09:54:34Z", "durationMs": 1000, "findingsCount": 0,
            "newIssuesCount": 0, "resolvedIssuesCount": 0, "error": null, "claimedBy": null,
            "attempts": 1, "notBefore": null, "targetKind": "container", "targetId": 9,
            "targetName": "nginx:1.27"}))
        .expect("scan")
    }

    /// The repositories' rule, for an image: the newest completed scan carrying an SBOM, the newer one without
    /// said, and with none the number of completed scans examined.
    #[test]
    fn an_image_s_latest_sbom_follows_the_repositories_rule() {
        let none = latest_of(&[]);
        assert_eq!((none.scan, none.completed_examined), (None, 0));

        let newest = latest_of(&[(scan(5), true)]);
        assert_eq!(newest.scan.map(|s| s.id), Some(5));
        assert_eq!(newest.newer_without_sbom, None);

        let older = latest_of(&[(scan(5), false), (scan(4), false), (scan(3), true)]);
        assert_eq!(older.scan.map(|s| s.id), Some(3));
        assert_eq!(older.newer_without_sbom.map(|s| s.id), Some(5));
        assert_eq!(older.completed_examined, 3);

        let without = latest_of(&[(scan(5), false), (scan(4), false)]);
        assert_eq!((without.scan, without.completed_examined), (None, 2));
    }
}
