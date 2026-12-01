package com.asmolabs.vectispire.core.scanning;

import com.asmolabs.vectispire.common.domain.access.Visibility;
import com.asmolabs.vectispire.common.domain.audit.AuditOperation;
import com.asmolabs.vectispire.common.domain.checklists.DocumentZip;
import com.asmolabs.vectispire.common.domain.crypto.Digests;
import com.asmolabs.vectispire.common.domain.errors.NotFoundException;
import com.asmolabs.vectispire.common.domain.users.Role;
import com.asmolabs.vectispire.common.scanning.EvidenceRaw;
import com.asmolabs.vectispire.common.scanning.EvidenceTool;
import com.asmolabs.vectispire.core.access.RowVisibility;
import com.asmolabs.vectispire.core.access.UserView;
import com.asmolabs.vectispire.core.audit.AuditLogService;
import com.asmolabs.vectispire.core.audit.RequestActor;
import com.asmolabs.vectispire.core.crypto.SigningKeyService;
import com.asmolabs.vectispire.core.scanning.persistence.ScanEntity;
import com.asmolabs.vectispire.core.scanning.persistence.ScanEvidenceEntity;
import com.asmolabs.vectispire.core.scanning.persistence.ScanEvidenceProvenanceRow;
import com.asmolabs.vectispire.core.scanning.persistence.ScanEvidenceRepository;
import com.asmolabs.vectispire.core.scanning.persistence.ScanRepository;
import com.asmolabs.vectispire.core.settings.ProductVersion;
import com.asmolabs.vectispire.core.targets.TargetNaming;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * How a scan was made, served (decision 0049 §4): its provenance to whoever sees the scan, and its signed evidence
 * bundle — provenance and raw outputs — to the roles that take a project's export.
 *
 * <h2>Who</h2>
 *
 * <p><b>The scan's target, through the caller's visibility, first</b> ({@link RowVisibility#requireVisibleScan}):
 * absent and hidden answer the same 404, so that a refusal says nothing of whether the scan exists. <b>Then, for
 * the bundle, the role</b> ({@link Role#takesExports}): a write account or an auditor; the platform governor's is
 * a 403, since a role is no secret, and comes after the scan's, as the project export orders them. The provenance
 * alone carries digests, versions and times, nothing a reader of the scan's findings does not already rely on;
 * the raw outputs name every file holding a secret, and stay behind the export's roles.
 *
 * <h2>What the bundle states</h2>
 *
 * <p>{@code evidence.json} lists the scan, its target, what it examined, each scanner's record, and the SHA-256 of
 * every other file in the zip; {@code evidence.json.sig} is its detached signature by the platform's key, as the
 * project export signs — one signature covering every file, the way a release's checksums file is signed. A scan
 * whose executor reported no evidence says so in words, never with an empty list of records. An output removed
 * by retention, or never kept, is absent from the zip and its record says why; nothing is cut short.
 *
 * <h2>One read, the zip, then the audit</h2>
 *
 * <p>The rows are read in one read-only transaction, the zip written outside it into a temporary file, and the
 * download audited ({@code SCAN_EVIDENCE_EXPORTED}, signalled {@code VECTI-SEC-041}) once it exists — the audit
 * log writes in a transaction of its own, and an entry naming a bundle nobody could receive would be false.
 */
@Service
public class ScanEvidenceService {

    /** The bundle's manifest, and its detached signature as cosign writes one. */
    static final String MANIFEST = "evidence.json";
    static final String SIGNATURE = MANIFEST + ".sig";
    static final String VERIFY = "VERIFY.txt";
    static final String RAW = "raw/";

    /** The manifest's name and version: what a reader checks before reading the rest. */
    static final String SCHEMA = "vectispire-scan-evidence";
    static final String SCHEMA_VERSION = "1.0";

    /** What a manifest says for a scan whose executor reported nothing (decision 0049 §4). */
    static final String NOT_REPORTED = "The executor that ran this scan reported no evidence — a scan from before "
            + "Vectispire recorded it, or one run by an agent older than that. No scanner's run is recorded, which "
            + "says nothing of whether the scanners ran.";

    private static final TypeReference<Map<String, Object>> DETAILS = new TypeReference<>() {};

    private final ScanRepository scans;
    private final ScanEvidenceRepository evidence;
    private final TargetNaming naming;
    private final SigningKeyService signing;
    private final ProductVersion productVersion;
    private final AuditLogService audit;
    private final ObjectMapper json;
    private final Clock clock;
    private final TransactionTemplate reading;

    public ScanEvidenceService(
            ScanRepository scans,
            ScanEvidenceRepository evidence,
            TargetNaming naming,
            SigningKeyService signing,
            ProductVersion productVersion,
            AuditLogService audit,
            ObjectMapper json,
            Clock clock,
            PlatformTransactionManager transactions) {
        this.scans = scans;
        this.evidence = evidence;
        this.naming = naming;
        this.signing = signing;
        this.productVersion = productVersion;
        this.audit = audit;
        this.json = json;
        this.clock = clock;
        this.reading = new TransactionTemplate(transactions);
        this.reading.setReadOnly(true);
    }

    /**
     * The scan's provenance, for anybody who sees it.
     *
     * @throws NotFoundException for a scan absent or hidden, in the same words
     */
    public ScanProvenance provenance(long scanId, Visibility allowed) {
        return reading.execute(status -> {
            ScanEntity scan = visible(scanId, allowed);
            return provenanceOf(scan, evidence.provenanceOf(scanId));
        });
    }

    /**
     * The scan's evidence bundle, signed, for this caller — audited once written.
     *
     * @param requester the signed-in account, or the account an integration key acts for
     * @throws NotFoundException for a scan absent or hidden, in the same words
     * @throws AccessDeniedException for a role that may not take an export
     */
    public ScanEvidenceDownload evidence(long scanId, UserView requester, Visibility allowed, RequestActor actor) {
        Read read = reading.execute(status -> {
            ScanEntity scan = visible(scanId, allowed);
            // The scan first, then the role: a governor asking for a scan that does not exist is told so in the
            // words anybody else is, and the 403 says nothing about the scan.
            requireMayExport(requester);
            List<ScanEvidenceEntity> rows = evidence.findByScanIdOrderByIdAsc(scanId);
            // The provenance from the very rows the outputs are read from, so that the manifest's records and its
            // files are one reading — the i-th record is the i-th row.
            return new Read(provenanceOf(scan, rows.stream().map(ScanEvidenceService::recordOf).toList()),
                    scan.getSbom(), scan.getStatus(), scan.getCreatedAt(), scan.getSubPath(), rows);
        });

        List<Part> parts = parts(read);
        byte[] manifest = manifest(read, parts);
        byte[] signature = signing.sign(manifest).getBytes(StandardCharsets.US_ASCII);
        String sha256 = Digests.sha256Hex(manifest);
        String fileName = "vectispire-scan-" + scanId + "-evidence.zip";
        Path file = write(fileName, manifest, signature, parts);
        long size;
        try {
            size = Files.size(file);
        } catch (IOException unreadable) {
            delete(file);
            throw new UncheckedIOException("The evidence bundle could not be measured.", unreadable);
        }

        ScanProvenance provenance = read.provenance();
        List<String> carried = parts.stream().map(Part::path).toList();
        // The digest first: the SIEM event carries the description bounded, and a long target name must not push out
        // the one value a SOC matches the file it later finds against.
        audit.record(actor.entry(AuditOperation.SCAN_EVIDENCE_EXPORTED, String.valueOf(scanId),
                "Scan evidence downloaded, evidence.json SHA-256 " + sha256 + ": scan " + scanId + " of "
                        + provenance.targetKind() + " \"" + provenance.targetName() + "\", "
                        + (provenance.reported() ? provenance.tools().size() + " scanner run(s)" : "no evidence reported")
                        + ", files " + (carried.isEmpty() ? "none" : String.join(", ", carried))
                        + ", signed with key " + signing.getKeyId() + "."));
        return new ScanEvidenceDownload(fileName, sha256, size, file);
    }

    /** What the bundle is built from, read in one transaction. */
    private record Read(ScanProvenance provenance, String sbom, String status, java.time.Instant createdAt,
            String subPath, List<ScanEvidenceEntity> rows) {}

    /**
     * A file of the bundle besides its manifest: the SBOM, or a scanner's kept output.
     *
     * @param recordId the record it belongs to, or null for the SBOM
     * @param content the SBOM's bytes, or null for an output written from its compressed form
     */
    private record Part(String path, String sha256, long bytes, String source, Long recordId, byte[] content,
            byte[] gzip) {}

    private List<Part> parts(Read read) {
        List<Part> parts = new ArrayList<>();
        if (read.sbom() != null) {
            byte[] sbom = read.sbom().getBytes(StandardCharsets.UTF_8);
            parts.add(new Part(RAW + EvidenceTool.SYFT.fileName(), Digests.sha256Hex(sbom), sbom.length,
                    "the scan's SBOM, as the cataloguer produced it", null, sbom, null));
        }
        Set<String> taken = new HashSet<>();
        parts.forEach(part -> taken.add(part.path()));
        for (ScanEvidenceEntity row : read.rows()) {
            Optional<EvidenceTool> tool = EvidenceTool.of(row.getTool());
            if (tool.isEmpty() || !tool.get().keepsRaw() || row.getRaw() == null || row.getRawSha256() == null
                    || row.getRawBytes() == null) {
                continue;
            }
            String path = RAW + tool.get().fileName();
            for (int second = 2; !taken.add(path); second++) {
                // A tool run twice in one scan: each output its own file, never one over the other.
                String name = tool.get().fileName();
                path = RAW + name.substring(0, name.indexOf('.')) + "-" + second + name.substring(name.indexOf('.'));
            }
            parts.add(new Part(path, row.getRawSha256(), row.getRawBytes(), tool.get().wireName() + "'s output",
                    row.getId(), null, row.getRaw()));
        }
        return parts;
    }

    private byte[] manifest(Read read, List<Part> parts) {
        ScanProvenance provenance = read.provenance();
        Map<Long, String> fileOfRecord = new LinkedHashMap<>();
        parts.stream().filter(part -> part.recordId() != null).forEach(part -> fileOfRecord.put(part.recordId(), part.path()));

        Map<String, Object> document = new LinkedHashMap<>();
        document.put("schema", SCHEMA);
        document.put("schema_version", SCHEMA_VERSION);
        document.put("generated_at", clock.instant().toString());
        document.put("generator", ordered("product", "Vectispire", "version", productVersion.get()));
        document.put("signing_key_id", signing.getKeyId());

        Map<String, Object> target = ordered("kind", provenance.targetKind(), "id", provenance.targetId(),
                "name", provenance.targetName());
        Map<String, Object> scan = ordered("id", provenance.scanId(), "status", read.status(),
                "created_at", read.createdAt() == null ? null : read.createdAt().toString(),
                "branch", provenance.branch(), "sub_path", read.subPath());
        scan.put("target", target);
        document.put("scan", scan);
        document.put("scanned_commit", provenance.scannedCommit());
        document.put("image_digest", provenance.imageDigest());
        document.put("executor_reported", provenance.reported());
        document.put("statement", provenance.reported() ? null : NOT_REPORTED);

        List<Map<String, Object>> tools = new ArrayList<>();
        for (int index = 0; index < provenance.tools().size(); index++) {
            ScanProvenance.ToolProvenance tool = provenance.tools().get(index);
            Long recordId = read.rows().get(index).getId();
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("tool", tool.tool());
            entry.put("image_ref", tool.imageRef());
            entry.put("image_digest", tool.imageDigest());
            entry.put("tool_version", tool.toolVersion());
            entry.put("started_at", tool.startedAt() == null ? null : tool.startedAt().toString());
            entry.put("ended_at", tool.endedAt() == null ? null : tool.endedAt().toString());
            entry.put("exit_code", tool.exitCode());
            entry.put("details", tool.details());
            entry.put("raw_file", fileOfRecord.get(recordId));
            entry.put("raw_sha256", tool.rawSha256());
            entry.put("raw_bytes", tool.rawBytes());
            entry.put("raw_absent_reason", tool.rawAbsentReason());
            tools.add(entry);
        }
        document.put("tools", tools);

        List<Map<String, Object>> files = new ArrayList<>();
        for (Part part : parts) {
            files.add(ordered("path", part.path(), "sha256", part.sha256(), "bytes", part.bytes(),
                    "source", part.source()));
        }
        document.put("files", files);
        try {
            return json.writerWithDefaultPrettyPrinter().writeValueAsBytes(document);
        } catch (IOException impossible) {
            throw new UncheckedIOException("The evidence manifest could not be written.", impossible);
        }
    }

    /**
     * The zip, in a temporary file readable by this process alone. The entries are dated as {@link DocumentZip}
     * dates them, so that one scan's bundle differs between two downloads by its manifest's date alone.
     */
    private Path write(String fileName, byte[] manifest, byte[] signature, List<Part> parts) {
        Path file;
        try {
            file = Files.createTempFile("vectispire-evidence-", ".zip");
        } catch (IOException unwritable) {
            throw new UncheckedIOException("The evidence bundle could not be staged.", unwritable);
        }
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(file))) {
            entry(zip, MANIFEST, manifest);
            entry(zip, SIGNATURE, signature);
            for (Part part : parts) {
                ZipEntry entry = new ZipEntry(part.path());
                entry.setTimeLocal(DocumentZip.ENTRY_TIME);
                zip.putNextEntry(entry);
                if (part.content() != null) {
                    zip.write(part.content());
                } else {
                    EvidenceRaw.Inflated written = EvidenceRaw.inflate(part.gzip(), part.bytes(), new Unclosed(zip));
                    // Checked as it is written, against the digest the signed manifest already states: a stored
                    // output that no longer matches would make the signature vouch for a file it does not describe.
                    if (!written.sha256().equals(part.sha256()) || written.bytes() != part.bytes()) {
                        throw new IllegalStateException("The stored output " + part.path() + " of " + fileName
                                + " no longer matches its recorded SHA-256; the bundle is not served.");
                    }
                }
                zip.closeEntry();
            }
            entry(zip, VERIFY, verify(parts).getBytes(StandardCharsets.UTF_8));
        } catch (IOException | RuntimeException failed) {
            delete(file);
            if (failed instanceof RuntimeException runtime) {
                throw runtime;
            }
            throw new UncheckedIOException("The evidence bundle could not be written.", (IOException) failed);
        }
        return file;
    }

    private static void entry(ZipOutputStream zip, String name, byte[] content) throws IOException {
        ZipEntry entry = new ZipEntry(name);
        entry.setTimeLocal(DocumentZip.ENTRY_TIME);
        zip.putNextEntry(entry);
        zip.write(content);
        zip.closeEntry();
    }

    /** The two commands an auditor runs, offline, in the directory the zip was extracted into. */
    static String verify(List<Part> parts) {
        StringBuilder text = new StringBuilder();
        text.append("""
                This bundle is one scan's evidence, signed by the Vectispire installation that ran it.

                1. Check the manifest's signature with the installation's public key, downloaded from
                   /api/v1/crypto/public-key.pub:

                   cosign verify-blob --key public-key.pub --signature evidence.json.sig evidence.json

                2. Check every other file against the SHA-256 the signed manifest lists for it ("files"):

                """);
        if (parts.isEmpty()) {
            text.append("   (no raw file in this bundle: evidence.json says why for each scanner)\n");
        } else {
            text.append("   sha256sum --check <<'EOF'\n");
            for (Part part : parts) {
                text.append("   ").append(part.sha256()).append("  ").append(part.path()).append('\n');
            }
            text.append("   EOF\n");
        }
        text.append("""

                The digests above are copied from evidence.json for convenience; only those in the signed
                manifest are vouched for. Gitleaks' report is reduced, on the executor, to the fields that
                locate a finding, and Semgrep's loses the source it quotes: evidence.json lists what was removed.
                """);
        return text.toString();
    }

    private ScanEntity visible(long scanId, Visibility allowed) {
        return RowVisibility.requireVisibleScan(scans.findById(scanId).orElse(null), ScanEntity::target, allowed);
    }

    private ScanProvenance provenanceOf(ScanEntity scan, List<ScanEvidenceProvenanceRow> rows) {
        TargetNaming.Names names = naming.forIds(
                scan.getRepoId() == null ? List.of() : List.of(scan.getRepoId()),
                scan.getContainerId() == null ? List.of() : List.of(scan.getContainerId()));
        List<ScanProvenance.ToolProvenance> tools = rows.stream().map(this::toolOf).toList();
        return new ScanProvenance(
                scan.getId(),
                names.kindOf(scan.getContainerId()),
                scan.getRepoId() != null ? scan.getRepoId() : scan.getContainerId(),
                names.of(scan.getRepoId(), scan.getContainerId()),
                scan.getBranch(),
                scan.getScannedCommit(),
                scan.getScannedImageDigest(),
                scan.isEvidenceReported(),
                tools);
    }

    private static ScanEvidenceProvenanceRow recordOf(ScanEvidenceEntity row) {
        return new ScanEvidenceProvenanceRow(row.getId(), row.getTool(), row.getImageRef(), row.getImageDigest(),
                row.getToolVersion(), row.getStartedAt(), row.getEndedAt(), row.getExitCode(), row.getDetails(),
                row.getRawSha256(), row.getRawBytes(), row.getRawAbsentReason());
    }

    private ScanProvenance.ToolProvenance toolOf(ScanEvidenceProvenanceRow row) {
        return new ScanProvenance.ToolProvenance(
                row.tool(),
                row.imageRef(),
                row.imageDigest(),
                row.toolVersion(),
                row.startedAt(),
                row.endedAt(),
                row.exitCode(),
                details(row.details()),
                row.rawAbsentReason() == null,
                row.rawSha256(),
                row.rawBytes(),
                row.rawAbsentReason());
    }

    private Map<String, Object> details(String stored) {
        if (stored == null || stored.isBlank()) {
            return Map.of();
        }
        try {
            return json.readValue(stored, DETAILS);
        } catch (IOException unreadable) {
            return Map.of();
        }
    }

    /** {@link Role#takesExports}: the project export's rule, the one role left out the platform governor. */
    static void requireMayExport(UserView requester) {
        boolean may = Optional.ofNullable(requester).flatMap(user -> Role.of(user.role()))
                .map(Role::takesExports).orElse(false);
        if (!may) {
            throw new AccessDeniedException("A scan's evidence is taken by a write account or an auditor; the "
                    + "platform governor's role acts on nothing a project holds.");
        }
    }

    private static Map<String, Object> ordered(Object... pairs) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int index = 0; index < pairs.length; index += 2) {
            map.put((String) pairs[index], pairs[index + 1]);
        }
        return map;
    }

    private static void delete(Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException ignored) {
            // The temporary directory's own cleaning gets it; nothing secret is in it — redacted outputs only.
        }
    }

    /** The zip's stream, handed to a writer that must not close it: the next entry follows. */
    private static final class Unclosed extends java.io.FilterOutputStream {
        Unclosed(OutputStream out) {
            super(out);
        }

        @Override
        public void write(byte[] bytes, int offset, int length) throws IOException {
            out.write(bytes, offset, length);
        }

        @Override
        public void close() {
            // Left open on purpose.
        }
    }
}
