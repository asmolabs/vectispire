package com.asmolabs.vectispire.core.scanning;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * How one scan was made, as its executor recorded it (decision 0049 §4) — the provenance alone: digests, versions,
 * times, nothing of any output, no signature. What {@code GET /api/v1/scans/{id}/provenance} answers.
 *
 * @param targetKind {@code repository} or {@code container}
 * @param targetName the target's name, or {@code deleted target} for one gone since
 * @param scannedCommit the commit the clone checked out; null for an image, or when the executor did not say
 * @param imageDigest the registry digest the pull resolved an image target to; null for a repository, or when
 *     the runtime did not say
 * @param reported whether the executor reported any evidence. False for a scan from before decision 0049 and for
 *     one an agent older than it ran: {@code tools} is then empty because nothing was recorded, which says
 *     nothing of whether the scanners ran — never read it as "no scanner ran"
 * @param tools each scanner run, in the order they ran; a scanner that did not run has no entry
 */
public record ScanProvenance(
        long scanId,
        String targetKind,
        Long targetId,
        String targetName,
        String branch,
        String scannedCommit,
        String imageDigest,
        boolean reported,
        List<ToolProvenance> tools) {

    /**
     * One scanner run.
     *
     * @param tool {@code syft}, {@code grype}, {@code gitleaks}, {@code semgrep} or {@code checkov}
     * @param imageRef the image the executor was configured to start, as named
     * @param imageDigest the registry digest the runtime started; null when it did not say
     * @param toolVersion the tool's own word for its version, or its image's label; null when neither says
     * @param exitCode null when the run was stopped before it exited — a timeout, a kill
     * @param details what else the run depended on: {@code database} and {@code databaseGeneration} for Grype,
     *     {@code rulesHash}, {@code ruleTreeSha256} and {@code ruleTreeFiles} for Semgrep, {@code configSha256} for
     *     Gitleaks, {@code redactedFields} wherever a redaction removed something
     * @param rawKept whether the output is kept, and so in the evidence bundle
     * @param rawSha256 SHA-256 of the output as kept — redacted, uncompressed — hex; null when none was read
     * @param rawBytes its size, uncompressed
     * @param rawAbsentReason why the output is not kept, when it is not
     */
    public record ToolProvenance(
            String tool,
            String imageRef,
            String imageDigest,
            String toolVersion,
            Instant startedAt,
            Instant endedAt,
            Integer exitCode,
            Map<String, Object> details,
            boolean rawKept,
            String rawSha256,
            Long rawBytes,
            String rawAbsentReason) {}
}
