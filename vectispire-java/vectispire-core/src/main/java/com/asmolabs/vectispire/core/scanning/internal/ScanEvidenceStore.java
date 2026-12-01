package com.asmolabs.vectispire.core.scanning.internal;

import com.asmolabs.vectispire.common.scanning.EvidenceRaw;
import com.asmolabs.vectispire.common.scanning.EvidenceTool;
import com.asmolabs.vectispire.common.scanning.ScanEvidence;
import com.asmolabs.vectispire.core.scanning.persistence.ScanEntity;
import com.asmolabs.vectispire.core.scanning.persistence.ScanEvidenceEntity;
import com.asmolabs.vectispire.core.scanning.persistence.ScanEvidenceRepository;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.OutputStream;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Writes a scan's evidence as its executor reported it (decision 0049 §3), in the transaction that writes the
 * scan's results.
 *
 * <p><b>What an executor reports is checked against the columns, and an agent is not trusted to have told the
 * truth about its output.</b> Each output is decompressed — bounded — and digested here, and kept only when it
 * matches the digest and size the executor declared: the bundle states those digests under the platform's key,
 * and a digest nobody checked would be a signature over a claim. A value that does not fit its column, or is not
 * of its kind — a commit that is not hexadecimal, a date past year 9999 — is left absent rather than cut, never
 * written as something it was not.
 */
@Component
public class ScanEvidenceStore {

    private static final Logger log = LoggerFactory.getLogger(ScanEvidenceStore.class);

    /**
     * How many records one scan keeps. Five scanners run once each; a result naming more is an executor's error
     * or its abuse, and the rest is dropped rather than letting one result fill the table.
     */
    static final int MAX_RECORDS = 32;

    /**
     * How large an output may decompress to and still be kept: past it, the executor's declared size was false or
     * the output is a compression bomb. Far above the scanner output ceiling (256 MiB by default), which bounds
     * what an honest executor reads in the first place.
     */
    static final long MAX_DECOMPRESSED_BYTES = 1024L * 1024 * 1024;

    /** How much of a record's details is kept; past it, a sentence saying so stands in for them. */
    static final int MAX_DETAILS_CHARACTERS = 64 * 1024;

    /** A git object id: SHA-1, or SHA-256 for a repository in that format. */
    private static final Pattern COMMIT = Pattern.compile("[0-9a-f]{40}|[0-9a-f]{64}");
    /** A registry digest: {@code algorithm:hex}. */
    private static final Pattern DIGEST = Pattern.compile("[a-z0-9]+(?:[.+_-][a-z0-9]+)*:[0-9a-fA-F]{32,}");
    private static final Pattern SHA256_HEX = Pattern.compile("[0-9a-f]{64}");

    /** The first instant MySQL's {@code datetime(6)} cannot hold. */
    private static final Instant YEAR_10000 = Instant.parse("9999-12-31T23:59:59Z");

    private final ScanEvidenceRepository evidence;
    private final ObjectMapper json;

    public ScanEvidenceStore(ScanEvidenceRepository evidence, ObjectMapper json) {
        this.evidence = evidence;
        this.json = json;
    }

    /**
     * Writes {@code reported} beside {@code scan} and marks the scan as carrying evidence — or, when the executor
     * reported none, marks it as not: an agent older than decision 0049 omits the field (0043 §2).
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public void record(ScanEntity scan, Optional<ScanEvidence> reported) {
        if (scan.isEvidenceReported()) {
            // A result written again — never in the ordinary course, since the write is fenced by the claim; if it
            // happens, the second report replaces the first rather than doubling every record.
            evidence.deleteByScanIdIn(List.of(scan.getId()));
        }
        scan.setEvidenceReported(reported.isPresent());
        scan.setScannedCommit(reported.flatMap(ScanEvidence::scannedCommit).filter(COMMIT.asMatchPredicate()).orElse(null));
        scan.setScannedImageDigest(reported.flatMap(ScanEvidence::imageDigest)
                .filter(digest -> digest.length() <= 128 && DIGEST.matcher(digest).matches())
                .orElse(null));
        if (reported.isEmpty()) {
            return;
        }
        List<ScanEvidence.ToolRun> runs = reported.get().tools();
        if (runs.size() > MAX_RECORDS) {
            log.warn("Scan {}: the executor reported {} scanner runs; the first {} are kept.", scan.getId(),
                    runs.size(), MAX_RECORDS);
        }
        runs.stream().limit(MAX_RECORDS).map(run -> row(scan.getId(), run)).flatMap(Optional::stream)
                .forEach(evidence::save);
    }

    /** One run as its row, or empty for a run this control plane cannot record: a tool it does not know, no times. */
    private Optional<ScanEvidenceEntity> row(long scanId, ScanEvidence.ToolRun run) {
        Optional<EvidenceTool> tool = EvidenceTool.of(run.tool());
        if (tool.isEmpty() || !storable(run.startedAt()) || !storable(run.endedAt())) {
            log.warn("Scan {}: a scanner run the executor reported is not recorded (an unknown tool, or no time).",
                    scanId);
            return Optional.empty();
        }
        ScanEvidenceEntity row = new ScanEvidenceEntity();
        row.setScanId(scanId);
        row.setTool(tool.get().wireName());
        row.setImageRef(run.imageRef() == null || run.imageRef().isBlank()
                ? "(not reported)"
                : run.imageRef().length() > 512 ? "(not kept: the reference ran past 512 characters)" : run.imageRef());
        row.setImageDigest(run.imageDigest()
                .filter(digest -> digest.length() <= 128 && DIGEST.matcher(digest).matches())
                .orElse(null));
        row.setToolVersion(run.toolVersion().filter(version -> !version.isBlank() && version.length() <= 128)
                .orElse(null));
        row.setStartedAt(run.startedAt());
        row.setEndedAt(run.endedAt());
        row.setExitCode(run.exitCode().orElse(null));
        row.setDetails(details(run));
        output(scanId, tool.get(), run, row);
        return Optional.of(row);
    }

    /**
     * The output, kept only when it is what the executor said it was; otherwise its declared digest and size, and
     * why the bytes are not here. Exactly one of {@code raw} and {@code rawAbsentReason} ends up set.
     */
    private static void output(long scanId, EvidenceTool tool, ScanEvidence.ToolRun run, ScanEvidenceEntity row) {
        Optional<String> declaredSha256 = run.rawSha256().filter(SHA256_HEX.asMatchPredicate());
        Optional<Long> declaredBytes = run.rawBytes().filter(bytes -> bytes >= 0);
        row.setRawSha256(declaredSha256.orElse(null));
        row.setRawBytes(declaredBytes.orElse(null));
        if (run.raw().isEmpty() || !tool.keepsRaw()) {
            row.setRawAbsentReason(reason(run.rawAbsentReason().orElse(tool.keepsRaw()
                    ? "The executor kept no output."
                    : "Kept as the scan's SBOM, not stored twice.")));
            return;
        }
        byte[] gzip = run.raw().get();
        if (gzip.length > EvidenceRaw.CAP_BYTES) {
            row.setRawAbsentReason("The executor sent " + gzip.length + " compressed bytes, over the "
                    + EvidenceRaw.CAP_BYTES + " a tool's output is kept to; not stored, never cut short.");
            return;
        }
        EvidenceRaw.Inflated inflated;
        try {
            inflated = EvidenceRaw.inflate(gzip, MAX_DECOMPRESSED_BYTES, OutputStream.nullOutputStream());
        } catch (IOException unreadable) {
            log.warn("Scan {}: the {} output its executor sent is not gzip within {} bytes; not kept.", scanId,
                    tool.wireName(), MAX_DECOMPRESSED_BYTES);
            row.setRawAbsentReason("The output the executor sent could not be decompressed within "
                    + MAX_DECOMPRESSED_BYTES + " bytes; not kept.");
            return;
        }
        if (declaredSha256.isEmpty() || !declaredSha256.get().equals(inflated.sha256())
                || declaredBytes.isEmpty() || declaredBytes.get() != inflated.bytes()) {
            log.warn("Scan {}: the {} output its executor sent does not match the digest or size it declared; not "
                    + "kept.", scanId, tool.wireName());
            row.setRawAbsentReason("The output the executor sent does not match the SHA-256 or size it declared; "
                    + "not kept, and the declared values are its executor's.");
            return;
        }
        row.setRaw(gzip);
    }

    private String details(ScanEvidence.ToolRun run) {
        try {
            String written = json.writeValueAsString(run.details());
            if (written.length() <= MAX_DETAILS_CHARACTERS) {
                return written;
            }
            return json.writeValueAsString(java.util.Map.of("notKept", "The executor's details ran to "
                    + written.length() + " characters, over the " + MAX_DETAILS_CHARACTERS + " kept."));
        } catch (JsonProcessingException unwritable) {
            return "{}";
        }
    }

    private static String reason(String reason) {
        String stripped = reason.strip();
        if (stripped.isEmpty()) {
            return "The executor kept no output, and did not say why.";
        }
        return stripped.length() <= 512 ? stripped : stripped.substring(0, 509) + "...";
    }

    private static boolean storable(Instant instant) {
        return instant != null && instant.isAfter(Instant.EPOCH) && instant.isBefore(YEAR_10000);
    }
}
