package com.asmolabs.vectispire.common.scanning;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * How a scan was made, as the executor that ran it recorded it (decision 0049): what it examined, and for each
 * scanner it started, what ran, when, how it ended and what it said.
 *
 * <p><b>Recorded where the scanners run, never on the control plane.</b> The control plane knows what it
 * configured; only the executor knows what an override or a re-tagged mirror resolved to on its host, which is
 * the difference an auditor asks about.
 *
 * <p><b>A scanner that did not run has no record</b> — not an empty one, which would say it ran with no image
 * and no version (decision 0007). And a scan whose executor reported no evidence at all — an agent older than
 * this record — carries none: absent on {@link ScanArtifacts}, never an instance with no tools.
 *
 * @param scannedCommit the commit the clone checked out, for a repository; absent for an image, or when the
 *     clone could not say
 * @param imageDigest the registry digest the pull resolved an image target to; absent for a repository, or when
 *     the runtime did not say
 */
public record ScanEvidence(Optional<String> scannedCommit, Optional<String> imageDigest, List<ToolRun> tools) {

    public ScanEvidence {
        scannedCommit = scannedCommit == null ? Optional.empty() : scannedCommit.filter(value -> !value.isBlank());
        imageDigest = imageDigest == null ? Optional.empty() : imageDigest.filter(value -> !value.isBlank());
        tools = tools == null ? List.of() : tools.stream().filter(Objects::nonNull).toList();
    }

    /**
     * One scanner's run.
     *
     * <p><b>A failed run keeps its record</b>: its provenance, its exit code — absent when the runtime stopped
     * it before it exited, a timeout or an out-of-memory kill — and its output if it wrote any.
     *
     * <p><b>The output is never cut short.</b> Either it is here whole, gzip-compressed ({@code raw}), or it is
     * absent with the reason ({@code rawAbsentReason}); its digest and size are kept whenever it was read, so
     * that a document stored elsewhere can still be matched against it. Exactly one of {@code raw} and {@code
     * rawAbsentReason} is present.
     *
     * @param tool the tool's wire name ({@link EvidenceTool}); text rather than the enum, so that a newer
     *     executor naming a tool this control plane does not know fails that record, not the whole result
     * @param imageRef the image the executor was configured to start, as named — a digest pin or an override
     * @param imageDigest the registry digest the runtime started — absent when it did not say
     * @param toolVersion the tool's own word for its version, or its image's {@code org.opencontainers.image.version}
     *     label — absent when neither says; never guessed
     * @param details what else the run depended on: the matcher's database, the rule set, the configuration — see
     *     decision 0049 §1. An empty object when there is nothing to add
     * @param raw the output, redacted where it has to be ({@link EvidenceRedaction}), gzip-compressed; base64 on
     *     the wire
     * @param rawSha256 SHA-256 of the output as kept — redacted, before compression — lowercase hex
     * @param rawBytes its size as kept, before compression
     */
    public record ToolRun(
            String tool,
            String imageRef,
            Optional<String> imageDigest,
            Optional<String> toolVersion,
            Instant startedAt,
            Instant endedAt,
            Optional<Integer> exitCode,
            JsonNode details,
            Optional<byte[]> raw,
            Optional<String> rawSha256,
            Optional<Long> rawBytes,
            Optional<String> rawAbsentReason) {

        public ToolRun {
            imageDigest = imageDigest == null ? Optional.empty() : imageDigest;
            toolVersion = toolVersion == null ? Optional.empty() : toolVersion;
            exitCode = exitCode == null ? Optional.empty() : exitCode;
            details = details == null || details.isNull() || details.isMissingNode()
                    ? JsonNodeFactory.instance.objectNode()
                    : details;
            raw = raw == null ? Optional.empty() : raw;
            rawSha256 = rawSha256 == null ? Optional.empty() : rawSha256;
            rawBytes = rawBytes == null ? Optional.empty() : rawBytes;
            rawAbsentReason = rawAbsentReason == null ? Optional.empty() : rawAbsentReason;
        }
    }
}
