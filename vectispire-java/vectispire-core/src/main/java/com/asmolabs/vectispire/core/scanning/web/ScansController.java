package com.asmolabs.vectispire.core.scanning.web;

import com.asmolabs.vectispire.common.domain.access.Visibility;
import com.asmolabs.vectispire.common.domain.apikeys.ApiKeyScope;
import com.asmolabs.vectispire.common.domain.issues.FindingType;
import com.asmolabs.vectispire.core.access.VisibilityService;
import com.asmolabs.vectispire.core.access.web.security.AcceptsApiKey;
import com.asmolabs.vectispire.core.access.web.security.RequiresAccount;
import com.asmolabs.vectispire.core.access.web.security.VectispirePrincipal;
import com.asmolabs.vectispire.core.access.web.security.RequestActors;
import com.asmolabs.vectispire.core.scanning.ScanEvidenceDownload;
import com.asmolabs.vectispire.core.scanning.ScanEvidenceService;
import com.asmolabs.vectispire.core.scanning.ScanFindingView;
import com.asmolabs.vectispire.core.scanning.ScanProvenance;
import com.asmolabs.vectispire.core.scanning.ScanQueryService;
import com.asmolabs.vectispire.core.scanning.ScanView;
import com.asmolabs.vectispire.core.targets.TargetNaming;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import org.springframework.core.io.InputStreamResource;
import org.springframework.core.io.Resource;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Scan history, and the detail of an individual scan.
 *
 * <p><b>The detail shows the scan's findings, not the target's backlog.</b> The two differ: the
 * backlog carries history — an issue seen three scans ago and still open belongs to it — while
 * a scan reports only what it observed that day. Conflating them would suggest a scan "found"
 * an issue it merely saw again.
 */
@Tag(name = "Scans", description = "Security scan lifecycle, pipeline execution and status reporting")
@RestController
@RequestMapping("/api/v1/scans")
@RequiresAccount
public class ScansController {

    private static final MediaType ZIP = MediaType.parseMediaType("application/zip");

    private final ScanQueryService scans;
    private final ScanEvidenceService evidence;
    private final VisibilityService visibility;

    public ScansController(ScanQueryService scans, ScanEvidenceService evidence, VisibilityService visibility) {
        this.scans = scans;
        this.evidence = evidence;
        this.visibility = visibility;
    }

    /**
     * @param notBefore for a waiting scan whose last attempt could not run, when it can be claimed
     *     again — the screen's "retry at"; null for one claimable now, and for every other status
     */
    public record ScanSummary(
            Long id,
            String status,
            String branch,
            Instant createdAt,
            Long durationMs,
            int findingsCount,
            int newIssuesCount,
            int resolvedIssuesCount,
            String error,
            String claimedBy,
            int attempts,
            Instant notBefore,
            String targetKind,
            Long targetId,
            String targetName) {}

    public record FindingView(
            Long id,
            String type,
            String severity,
            String identifier,
            String packageName,
            String packageVersion,
            String fixVersions,
            String filePath,
            Integer line,
            String description,
            String link,
            String tool,
            String toolName,
            String toolVersion) {}

    /**
     * @param findingsTruncated said explicitly, or a scan of a thousand findings would show five
     *     hundred in silence
     * @param projectType and {@code projectVersion} what the scanned tree says about itself, both
     *     null when it carries no manifest this can read. On the detail rather than in the list:
     *     it answers "which build did this" for one scan, and would be a column of blanks in a
     *     history where most rows are container scans
     * @param examinedTypes the built-in finding types whose step produced in this scan, as wire names,
     *     sorted — a type left out was not examined, so its issues were left as they were. Null when
     *     the scan never recorded it: every scan from before this version, and one that never ran.
     *     Null is "unknown", never "examined nothing", which is the empty list
     */
    public record ScanDetail(
            ScanSummary scan,
            String subPath,
            String projectType,
            String projectVersion,
            boolean hasSbom,
            List<FindingView> findings,
            long findingsTotal,
            boolean findingsTruncated,
            List<com.asmolabs.vectispire.core.scanning.PluginOutcome> plugins,
            List<String> examinedTypes) {}

    @Operation(summary = "List scan history", description = "Returns historical security scans with filtering by "
            + "repository or container target, newest first, among the targets visible to the caller. With offset, the "
            + "page that starts there: the same array, cut from what the caller sees; a page shorter than limit is the "
            + "last.")
    @ApiResponse(responseCode = "200", description = "Scan history retrieved successfully")
    @AcceptsApiKey(ApiKeyScope.READ)
    @GetMapping
    public List<ScanSummary> list(
            @AuthenticationPrincipal VectispirePrincipal principal,
            @Parameter(description = "Filter by repository ID") @RequestParam(name = "repo_id", required = false) Long repoId,
            @Parameter(description = "Filter by container ID") @RequestParam(name = "container_id", required = false) Long containerId,
            @Parameter(description = "Maximum results to return") @RequestParam(required = false, defaultValue = "50") int limit,
            @Parameter(description = "Scans to skip, zero or a multiple of limit as read (1 to 200, a value outside "
                    + "brought within); 400 otherwise. For a reader of more than 1,000 targets, offset plus limit is "
                    + "10,000 at most; 400 beyond.", schema = @Schema(type = "integer", format = "int32", minimum = "0"))
            @RequestParam(required = false) Integer offset) {

        ScanQueryService.History history = scans.history(allowed(principal), repoId, containerId, limit, offset);
        return history.scans().stream()
                .map(scan -> summaryOf(scan, history.names()))
                .toList();
    }

    @Operation(summary = "Get scan detail", description = "Returns full details and raw findings observed during a specific scan.")
    @ApiResponse(responseCode = "200", description = "Scan details retrieved successfully")
    @AcceptsApiKey(ApiKeyScope.READ)
    @GetMapping("/{id}")
    public ScanDetail detail(
            @AuthenticationPrincipal VectispirePrincipal principal,
            @Parameter(description = "Scan ID", required = true) @PathVariable long id) {
        ScanQueryService.Detail detail = scans.detail(id, allowed(principal));
        ScanView scan = detail.scan();

        return new ScanDetail(
                summaryOf(scan, detail.names()),
                scan.subPath(),
                scan.projectType(),
                scan.version(),
                // The SBOM is not returned here: it weighs megabytes and the screen shows none
                // of it. It is served whole by `/{id}/sbom` instead, so a caller who wants it
                // asks for it.
                scan.sbom() != null,
                detail.findings().stream().map(ScansController::viewOf).toList(),
                detail.findingsTotal(),
                detail.findingsTruncated(),
                scan.plugins(),
                scan.examinedTypes()
                        .map(types -> types.stream().map(FindingType::wireName).sorted().toList())
                        .orElse(null));
    }

    /**
     * The SBOM exactly as the cataloguer produced it.
     *
     * <p><b>This route was documented and did not exist.</b> The README announced it twice, the
     * API key scope offered "retrieve SARIF, OpenVEX, SBOM", the detail payload carried a
     * {@code hasSbom} flag and this very class said its export had its own route — four claims,
     * no mapping. The document was already stored on every scan; only the way out was missing.
     *
     * <p>Served verbatim rather than re-serialized: an SBOM is consumed by other tools, and a
     * document that has been through a parser and a writer is no longer byte-for-byte what the
     * cataloguer signed off. 404 when the scan produced none — a scan that failed before the
     * inventory has no SBOM, and an empty document would claim it inventoried nothing.
     */
    @Operation(summary = "Download scan SBOM", description = "Returns the complete Software Bill of Materials (SBOM) produced during this scan.")
    @ApiResponse(
            responseCode = "200",
            // Syft's native JSON, served byte for byte — see decision 0016. This said "CycloneDX /
            // SPDX" and served neither, which is what an integrator builds against before
            // discovering the parse fails. The generated CycloneDX-with-VEX document is a
            // different endpoint: /api/v1/cyclonedx.
            description = "Syft native JSON SBOM document, exactly as the cataloguer produced it")
    @AcceptsApiKey(ApiKeyScope.READ)
    @GetMapping(value = "/{id}/sbom", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<String> sbom(
            @AuthenticationPrincipal VectispirePrincipal principal,
            @Parameter(description = "Scan ID", required = true) @PathVariable long id) {
        String document = scans.sbom(id, allowed(principal));

        // An attachment: the payload runs to megabytes of JSON, and a browser asked to render it
        // inline freezes on the tab rather than saving the file the caller came for.
        return ResponseEntity.ok()
                .header(
                        HttpHeaders.CONTENT_DISPOSITION,
                        ContentDisposition.attachment()
                                .filename("vectispire-scan-" + id + ".sbom.json")
                                .build()
                                .toString())
                .contentType(MediaType.APPLICATION_JSON)
                .body(document);
    }

    /**
     * How the scan was made: the provenance alone — no output, no signature — for the scan's page (decision 0049 §4).
     * Anybody who sees the scan: it carries digests, versions and times, nothing a reader of its findings does not
     * already rely on.
     */
    @Operation(summary = "Scan provenance", description = "How the scan was made (decision 0049), as the executor "
            + "that ran it recorded it: the commit the clone checked out (scannedCommit) or, for an image, the digest "
            + "the pull resolved (imageDigest), and for each scanner that ran — syft, grype, gitleaks, semgrep, "
            + "checkov — the image it was configured to start (imageRef), the digest the runtime resolved, the tool's "
            + "version, startedAt, endedAt and exitCode (null when the run was stopped before it exited), its details "
            + "(grype: database and databaseGeneration; semgrep: rulesHash, ruleTreeSha256, ruleTreeFiles; gitleaks: "
            + "configSha256; redactedFields wherever a redaction removed something), and whether its raw output is "
            + "kept, with its SHA-256 and size, or rawAbsentReason. No raw output. A field the executor did not report "
            + "is null, never guessed; a scanner that did not run has no entry. reported is false for a scan whose "
            + "executor reported no evidence — one from before this record, or an agent older than it — and tools is "
            + "then empty because nothing was recorded, not because nothing ran. Accepts an integration key with the "
            + "read scope. 404 \"Scan not found.\" for a scan absent or outside the caller's visibility.")
    @AcceptsApiKey(ApiKeyScope.READ)
    @GetMapping("/{id}/provenance")
    public ScanProvenance provenance(
            @AuthenticationPrincipal VectispirePrincipal principal,
            @Parameter(description = "Scan ID", required = true) @PathVariable long id) {
        return evidence.provenance(id, allowed(principal));
    }

    /**
     * The scan's signed evidence bundle (decision 0049 §4). {@code @RequiresAccount} from the class rather than a
     * narrower marker: the auditor takes one too, and the one role left out — the platform governor — is refused
     * by the service, after the scan, so that the refusal says nothing of whether it exists.
     */
    @Operation(summary = "Download scan evidence", description = "A zip, for an auditor who asks how the scan was "
            + "made rather than what it found (decision 0049): evidence.json — the scan, its target, the commit "
            + "cloned or the image digest pulled, each scanner's provenance as the provenance route gives it, and the "
            + "SHA-256 and size of every other file in the zip (files); evidence.json.sig — its detached signature "
            + "by the platform's key, to check with cosign verify-blob --key against /api/v1/crypto/public-key.pub, "
            + "one signature covering every file; raw/syft.json (the scan's SBOM), raw/grype.json, raw/semgrep.json, "
            + "raw/gitleaks.redacted.json and raw/checkov.json for the scanners whose output is kept; VERIFY.txt with "
            + "the cosign and sha256sum commands. No secret value: Gitleaks' report is reduced on the executor to "
            + "the fields that locate a finding, Semgrep's loses the source it quotes, and evidence.json lists what "
            + "was removed. An output over 16 MiB compressed, or removed by retention, is absent and its record "
            + "says why — never cut short. A scan whose executor reported no evidence still downloads, its "
            + "evidence.json saying so. Always an attachment. For write accounts and auditors who see the scan's "
            + "target; accepts an integration key with the export scope. 404 \"Scan not found.\" for a scan absent "
            + "or outside the caller's visibility; 403 for the platform governor. Audited SCAN_EVIDENCE_EXPORTED, "
            + "signalled VECTI-SEC-041.")
    @ApiResponse(responseCode = "200", description = "The evidence bundle, application/zip",
            content = @Content(mediaType = "application/zip", schema = @Schema(type = "string", format = "binary")))
    @AcceptsApiKey(ApiKeyScope.EXPORT)
    @GetMapping(value = "/{id}/evidence", produces = "application/zip")
    public ResponseEntity<Resource> evidence(
            @AuthenticationPrincipal VectispirePrincipal principal,
            @Parameter(description = "Scan ID", required = true) @PathVariable long id,
            HttpServletRequest request) throws IOException {
        ScanEvidenceDownload bundle = evidence.evidence(id, principal.requireUser(), allowed(principal),
                RequestActors.of(principal, request));
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        ContentDisposition.attachment().filename(bundle.fileName(), StandardCharsets.UTF_8).build().toString())
                .header("X-Content-Type-Options", "nosniff")
                .contentType(ZIP)
                .contentLength(bundle.size())
                .body(new InputStreamResource(bundle.open()));
    }

    private Visibility allowed(VectispirePrincipal principal) {
        return visibility.of(principal.user().orElse(null), principal.credentialRestriction());
    }

    private static ScanSummary summaryOf(ScanView scan, TargetNaming.Names names) {
        return new ScanSummary(
                scan.id(),
                scan.status(),
                scan.branch(),
                scan.createdAt(),
                scan.durationMs(),
                scan.findingsCount(),
                scan.newIssuesCount(),
                scan.resolvedIssuesCount(),
                scan.error(),
                scan.claimedBy(),
                scan.attempts(),
                scan.notBefore(),
                scan.repoId() != null ? "repository" : "container",
                scan.repoId() != null ? scan.repoId() : scan.containerId(),
                names.of(scan.repoId(), scan.containerId()));
    }

    private static FindingView viewOf(ScanFindingView finding) {
        return new FindingView(
                finding.id(),
                finding.type(),
                finding.severity(),
                finding.identifier(),
                finding.packageName(),
                finding.packageVersion(),
                finding.fixVersions(),
                finding.filePath(),
                finding.line(),
                finding.description(),
                finding.link(),
                finding.tool(),
                finding.toolName(),
                finding.toolVersion());
    }
}
