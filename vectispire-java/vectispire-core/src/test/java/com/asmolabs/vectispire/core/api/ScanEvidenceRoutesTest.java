package com.asmolabs.vectispire.core.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.asmolabs.vectispire.common.domain.access.VisibilityMode;
import com.asmolabs.vectispire.common.domain.crypto.CosignSigner;
import com.asmolabs.vectispire.common.domain.crypto.Digests;
import com.asmolabs.vectispire.common.domain.scans.ScanStatus;
import com.asmolabs.vectispire.common.domain.settings.Setting;
import com.asmolabs.vectispire.common.domain.users.Role;
import com.asmolabs.vectispire.common.scanning.EvidenceRaw;
import com.asmolabs.vectispire.common.scanning.EvidenceTool;
import com.asmolabs.vectispire.common.scanning.ScanEvidence;
import com.asmolabs.vectispire.core.audit.persistence.AuditLogEntity;
import com.asmolabs.vectispire.core.audit.persistence.AuditLogRepository;
import com.asmolabs.vectispire.core.outbox.persistence.OutboxMessageRepository;
import com.asmolabs.vectispire.core.scanning.RetentionService;
import com.asmolabs.vectispire.core.scanning.internal.ScanEvidenceStore;
import com.asmolabs.vectispire.core.scanning.persistence.ScanEntity;
import com.asmolabs.vectispire.core.scanning.persistence.ScanEvidenceRepository;
import com.asmolabs.vectispire.core.scanning.persistence.ScanRepository;
import com.asmolabs.vectispire.core.settings.SettingsService;
import com.asmolabs.vectispire.core.siem.SiemEvents;
import com.asmolabs.vectispire.core.targets.persistence.GitRepositoryRepository;
import com.asmolabs.vectispire.core.targets.persistence.RepositoryEntity;
import com.fasterxml.jackson.databind.JsonNode;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * A scan's evidence (decision 0049), through its two routes: the provenance any reader of the scan sees, and the
 * signed bundle the export roles take — what each holds, who may have it, the audit entry and the SIEM event, an
 * agent that reported none, the ingestion's checks, the retention purge and the deletion.
 */
@DisplayName("a scan's evidence, through the routes")
class ScanEvidenceRoutesTest extends ApiTestBase {

    /** Planted in Gitleaks' report as the executor read it: the redaction there must have removed it. */
    private static final String SECRET_VALUE = "ghp_PLANTEDSECRET0123456789abcdefghijklm"; // gitleaks:allow — invented canary
    private static final String COMMIT = "0123456789abcdef0123456789abcdef01234567";
    private static final String DIGEST = "sha256:" + "d".repeat(64);
    private static final String SBOM = "{\"artifacts\":[],\"descriptor\":{\"name\":\"syft\",\"version\":\"1.18.1\"}}";
    private static final String GRYPE = "{\"matches\":[],\"descriptor\":{\"version\":\"0.87.0\",\"db\":{\"schemaVersion\":6}}}";

    @Autowired
    private SettingsService settings;

    @Autowired
    private GitRepositoryRepository repositories;

    @Autowired
    private ScanRepository scans;

    @Autowired
    private ScanEvidenceRepository evidence;

    @Autowired
    private ScanEvidenceStore store;

    @Autowired
    private RetentionService retention;

    @Autowired
    private AuditLogRepository auditLog;

    @Autowired
    private OutboxMessageRepository outbox;

    @Autowired
    private PlatformTransactionManager transactions;

    private long repository;
    private long scan;

    @BeforeEach
    void scanned() {
        repository = repository();
        scan = scanOf(repository, SBOM);
        record(scan, Optional.of(new ScanEvidence(Optional.of(COMMIT), Optional.empty(), List.of(
                run(EvidenceTool.SYFT, SBOM, Optional.of(0)),
                run(EvidenceTool.GRYPE, GRYPE, Optional.of(0)),
                run(EvidenceTool.GITLEAKS, """
                        [{"RuleID":"github-pat","File":"/repo/source/app.py","StartLine":1,"Secret":"%s"}]"""
                        .formatted(SECRET_VALUE), Optional.of(0)),
                run(EvidenceTool.SEMGREP, "{\"results\":[],\"errors\":[],\"version\":\"1.102.0\"}", Optional.empty())))));
    }

    @Nested
    @DisplayName("the provenance")
    class Provenance {

        @Test
        @DisplayName("names the commit and each scanner's run, with no output and no secret")
        void served() throws Exception {
            MvcResult result = mvc.perform(authenticated(get(provenanceOf(scan)), asReader()))
                    .andExpect(status().isOk()).andReturn();
            String body = result.getResponse().getContentAsString(StandardCharsets.UTF_8);
            JsonNode provenance = json.readTree(body);

            assertThat(body).doesNotContain(SECRET_VALUE);
            assertThat(provenance.path("scanId").asLong()).isEqualTo(scan);
            assertThat(provenance.path("targetKind").asText()).isEqualTo("repository");
            assertThat(provenance.path("targetId").asLong()).isEqualTo(repository);
            assertThat(provenance.path("scannedCommit").asText()).isEqualTo(COMMIT);
            assertThat(provenance.path("imageDigest").isNull()).isTrue();
            assertThat(provenance.path("reported").asBoolean()).isTrue();
            assertThat(provenance.path("tools")).extracting(tool -> tool.path("tool").asText())
                    .containsExactly("syft", "grype", "gitleaks", "semgrep");
            JsonNode grype = provenance.path("tools").path(1);
            assertThat(grype.path("imageDigest").asText()).isEqualTo(DIGEST);
            assertThat(grype.path("toolVersion").asText()).isEqualTo("v-grype");
            assertThat(grype.path("exitCode").asInt()).isZero();
            assertThat(grype.path("details").path("databaseGeneration").asText()).isEqualTo("gen-1");
            assertThat(grype.path("rawKept").asBoolean()).isTrue();
            assertThat(grype.path("rawSha256").asText()).isEqualTo(Digests.sha256Hex(GRYPE));
            assertThat(grype.has("raw")).as("no output on this route").isFalse();
            JsonNode syft = provenance.path("tools").path(0);
            assertThat(syft.path("rawKept").asBoolean()).isFalse();
            assertThat(syft.path("rawAbsentReason").asText()).contains("SBOM");
            assertThat(provenance.path("tools").path(3).path("exitCode").isNull()).as("stopped before it exited").isTrue();
        }

        @Test
        @DisplayName("is the same 404 for a scan outside the reader's visibility and one that does not exist")
        void hiddenIsAbsent() throws Exception {
            settings.set(Setting.TARGET_VISIBILITY, VisibilityMode.ASSIGNED.wireName());
            String stranger = tokenFor("stranger-" + System.nanoTime(), Role.USER, false);
            assertNotFound(mvc.perform(authenticated(get(provenanceOf(scan)), stranger)));
            assertNotFound(mvc.perform(authenticated(get(provenanceOf(scan + 100_000)), stranger)));
            mvc.perform(authenticated(get(provenanceOf(scan)), key(Map.of("name", "reader", "scopes", List.of("read")))))
                    .andExpect(status().isOk());
            mvc.perform(get(provenanceOf(scan))).andExpect(status().isUnauthorized());
        }
    }

    @Nested
    @DisplayName("the bundle")
    class Bundle {

        @Test
        @DisplayName("holds the signed manifest, each kept output under its digest, the SBOM and VERIFY.txt — and no secret")
        void signedAndComplete() throws Exception {
            exportTo("127.0.0.1:9");
            String developer = asReader();

            Map<String, byte[]> parts = unzip(download(developer));

            assertThat(parts.keySet()).containsExactly("evidence.json", "evidence.json.sig", "raw/syft.json",
                    "raw/grype.json", "raw/gitleaks.redacted.json", "raw/semgrep.json", "VERIFY.txt");
            byte[] manifest = parts.get("evidence.json");
            PublicKey published = CosignSigner.parsePublicKey(mvc.perform(get("/api/v1/crypto/public-key.pub"))
                    .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
            String signature = new String(parts.get("evidence.json.sig"), StandardCharsets.US_ASCII);
            assertThat(CosignSigner.verify(manifest, signature, published)).isTrue();
            byte[] tampered = manifest.clone();
            tampered[tampered.length / 2] ^= 1;
            assertThat(CosignSigner.verify(tampered, signature, published)).as("one bit changed").isFalse();

            JsonNode document = json.readTree(manifest);
            assertThat(document.path("schema").asText()).isEqualTo("vectispire-scan-evidence");
            assertThat(document.at("/scan/id").asLong()).isEqualTo(scan);
            assertThat(document.at("/scan/target/id").asLong()).isEqualTo(repository);
            assertThat(document.path("scanned_commit").asText()).isEqualTo(COMMIT);
            assertThat(document.path("executor_reported").asBoolean()).isTrue();
            assertThat(document.path("statement").isNull()).isTrue();
            assertThat(document.path("tools")).hasSize(4);
            assertThat(document.at("/tools/1/raw_file").asText()).isEqualTo("raw/grype.json");
            assertThat(document.at("/tools/0/raw_file").isNull()).as("syft's output is the SBOM's file").isTrue();
            for (JsonNode file : document.path("files")) {
                byte[] content = parts.get(file.path("path").asText());
                assertThat(Digests.sha256Hex(content)).as(file.path("path").asText()).isEqualTo(file.path("sha256").asText());
                assertThat((long) content.length).isEqualTo(file.path("bytes").asLong());
            }
            assertThat(new String(parts.get("raw/syft.json"), StandardCharsets.UTF_8)).isEqualTo(SBOM);
            assertThat(new String(parts.get("raw/grype.json"), StandardCharsets.UTF_8)).isEqualTo(GRYPE);
            assertThat(new String(parts.get("raw/gitleaks.redacted.json"), StandardCharsets.UTF_8))
                    .contains("github-pat").doesNotContain(SECRET_VALUE);
            for (byte[] part : parts.values()) {
                assertThat(new String(part, StandardCharsets.UTF_8)).doesNotContain(SECRET_VALUE);
            }
            assertThat(new String(parts.get("VERIFY.txt"), StandardCharsets.UTF_8))
                    .contains("cosign verify-blob --key public-key.pub --signature evidence.json.sig evidence.json")
                    .contains("sha256sum --check")
                    .contains(Digests.sha256Hex(GRYPE) + "  raw/grype.json");

            String sha256 = Digests.sha256Hex(manifest);
            assertThat(entries("SCAN_EVIDENCE_EXPORTED")).singleElement().satisfies(entry -> {
                assertThat(entry.getResourceId()).isEqualTo(String.valueOf(scan));
                assertThat(entry.getDescription()).contains(sha256).contains("raw/grype.json");
            });
            assertThat(queued("SCAN_EVIDENCE_EXPORTED")).as("signalled VECTI-SEC-041").hasSize(1);
        }

        @Test
        @DisplayName("write accounts and auditors take one; the governor does not, after the scan's 404; nobody anonymous")
        void theRoles() throws Exception {
            mvc.perform(authenticated(get(evidenceOf(scan)), asAuditor())).andExpect(status().isOk());
            mvc.perform(authenticated(get(evidenceOf(scan)), asSecurityChampion())).andExpect(status().isOk());
            String governor = tokenFor("governor-" + System.nanoTime(), Role.SUPERUSER, false);
            mvc.perform(authenticated(get(evidenceOf(scan)), governor)).andExpect(status().isForbidden());
            assertNotFound(mvc.perform(authenticated(get(evidenceOf(scan + 100_000)), governor)));
            mvc.perform(get(evidenceOf(scan))).andExpect(status().isUnauthorized());
            assertThat(entries("SCAN_EVIDENCE_EXPORTED")).as("only the two handed over").hasSize(2);
        }

        @Test
        @DisplayName("outside the reader's visibility, the same 404 as a scan that does not exist")
        void hiddenIsAbsent() throws Exception {
            settings.set(Setting.TARGET_VISIBILITY, VisibilityMode.ASSIGNED.wireName());
            String stranger = tokenFor("stranger-" + System.nanoTime(), Role.USER, false);
            assertNotFound(mvc.perform(authenticated(get(evidenceOf(scan)), stranger)));
            assertNotFound(mvc.perform(authenticated(get(evidenceOf(scan + 100_000)), stranger)));
            assertThat(entries("SCAN_EVIDENCE_EXPORTED")).isEmpty();
        }

        @Test
        @DisplayName("an integration key needs the export scope, and one narrowed to another target never sees it")
        void theKeys() throws Exception {
            mvc.perform(authenticated(get(evidenceOf(scan)), key(Map.of("name", "exporter", "scopes", List.of("export")))))
                    .andExpect(status().isOk());
            mvc.perform(authenticated(get(evidenceOf(scan)), key(Map.of("name", "reader", "scopes", List.of("read")))))
                    .andExpect(status().isForbidden());
            long other = repository();
            assertNotFound(mvc.perform(authenticated(get(evidenceOf(scan)), key(Map.of("name", "narrowed",
                    "scopes", List.of("export"), "target_kind", "repository", "target_id", other)))));
        }

        @Test
        @DisplayName("an agent that reported no evidence: the bundle downloads and says so, with no empty records")
        void notReported() throws Exception {
            long older = scanOf(repository, SBOM);
            record(older, Optional.empty());

            Map<String, byte[]> parts = unzip(mvc.perform(authenticated(get(evidenceOf(older)), asReader()))
                    .andExpect(status().isOk()).andReturn().getResponse().getContentAsByteArray());

            JsonNode document = json.readTree(parts.get("evidence.json"));
            assertThat(document.path("executor_reported").asBoolean()).isFalse();
            assertThat(document.path("statement").asText()).contains("reported no evidence");
            assertThat(document.path("tools")).isEmpty();
            assertThat(document.path("scanned_commit").isNull()).isTrue();
            assertThat(parts.keySet()).containsExactly("evidence.json", "evidence.json.sig", "raw/syft.json", "VERIFY.txt");
            JsonNode provenance = json.readTree(mvc.perform(authenticated(get(provenanceOf(older)), asReader()))
                    .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
            assertThat(provenance.path("reported").asBoolean()).isFalse();
            assertThat(provenance.path("tools")).isEmpty();
        }
    }

    @Nested
    @DisplayName("what is stored")
    class Stored {

        @Test
        @DisplayName("an output that is not what its executor declared is not kept; an unknown tool and a bad commit are not written")
        void ingestionChecks() throws Exception {
            long checked = scanOf(repository, null);
            ScanEvidence.ToolRun honest = run(EvidenceTool.GRYPE, GRYPE, Optional.of(0));
            ScanEvidence.ToolRun lying = new ScanEvidence.ToolRun("semgrep", "semgrep/semgrep", Optional.empty(),
                    Optional.empty(), honest.startedAt(), honest.endedAt(), Optional.of(0), null, honest.raw(),
                    honest.rawSha256(), Optional.of(honest.rawBytes().orElseThrow() + 1), Optional.empty());
            ScanEvidence.ToolRun forged = new ScanEvidence.ToolRun("gitleaks", "zricethezav/gitleaks", Optional.empty(),
                    Optional.empty(), honest.startedAt(), honest.endedAt(), Optional.of(0), null, honest.raw(),
                    Optional.of("0".repeat(64)), honest.rawBytes(), Optional.empty());
            ScanEvidence.ToolRun bomb = new ScanEvidence.ToolRun("checkov", "bridgecrew/checkov", Optional.empty(),
                    Optional.empty(), honest.startedAt(), honest.endedAt(), Optional.of(0), null,
                    Optional.of("not gzip at all".getBytes(StandardCharsets.UTF_8)), honest.rawSha256(),
                    honest.rawBytes(), Optional.empty());
            ScanEvidence.ToolRun unknown = new ScanEvidence.ToolRun("trivy", "aquasec/trivy", Optional.empty(),
                    Optional.empty(), honest.startedAt(), honest.endedAt(), Optional.of(0), null, Optional.empty(),
                    Optional.empty(), Optional.empty(), Optional.of("n/a"));
            record(checked, Optional.of(new ScanEvidence(Optional.of("main; rm -rf /"), Optional.empty(),
                    List.of(honest, lying, forged, bomb, unknown))));

            JsonNode provenance = json.readTree(mvc.perform(authenticated(get(provenanceOf(checked)), asReader()))
                    .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
            assertThat(provenance.path("scannedCommit").isNull()).as("not a commit id").isTrue();
            assertThat(provenance.path("tools")).extracting(tool -> tool.path("tool").asText())
                    .containsExactly("grype", "semgrep", "gitleaks", "checkov");
            assertThat(provenance.at("/tools/0/rawKept").asBoolean()).isTrue();
            assertThat(provenance.at("/tools/1/rawKept").asBoolean()).isFalse();
            assertThat(provenance.at("/tools/1/rawAbsentReason").asText()).contains("does not match");
            assertThat(provenance.at("/tools/2/rawKept").asBoolean()).as("the right size under another digest").isFalse();
            assertThat(provenance.at("/tools/2/rawAbsentReason").asText()).contains("does not match");
            assertThat(provenance.at("/tools/3/rawAbsentReason").asText()).contains("could not be decompressed");
        }

        @Test
        @DisplayName("retention drops the outputs with the SBOM and keeps the provenance, saying when")
        void retentionDropsTheOutputs() throws Exception {
            settings.set(Setting.RETENTION_KEEP_PER_TARGET, "1");
            settings.set(Setting.RETENTION_MAX_AGE_DAYS, "0");
            // An older scan whose only payload is its evidence: still a payload the purge must find.
            long older = scanOf(repository, null);
            ScanEntity aged = scans.findById(older).orElseThrow();
            aged.setCreatedAt(Instant.now().minus(30, ChronoUnit.DAYS).truncatedTo(ChronoUnit.MILLIS));
            scans.save(aged);
            record(older, Optional.of(new ScanEvidence(Optional.of(COMMIT), Optional.empty(),
                    List.of(run(EvidenceTool.GRYPE, GRYPE, Optional.of(0))))));
            ScanEntity newest = scans.findById(scan).orElseThrow();
            newest.setCreatedAt(Instant.now().truncatedTo(ChronoUnit.MILLIS));
            scans.save(newest);

            assertThat(retention.findPrunable()).contains(older).doesNotContain(scan);
            retention.prune();

            assertThat(evidence.findByScanIdOrderByIdAsc(older)).singleElement().satisfies(row -> {
                assertThat(row.getRaw()).isNull();
                assertThat(row.getRawAbsentReason()).startsWith("Removed by retention on ");
                assertThat(row.getRawSha256()).as("the provenance stays").isEqualTo(Digests.sha256Hex(GRYPE));
                assertThat(row.getToolVersion()).isEqualTo("v-grype");
            });
            assertThat(evidence.findByScanIdOrderByIdAsc(scan)).filteredOn(row -> row.getRaw() != null).hasSize(3);
            Map<String, byte[]> parts = unzip(download(asReader(), older));
            assertThat(parts.keySet()).containsExactly("evidence.json", "evidence.json.sig", "VERIFY.txt");
            assertThat(json.readTree(parts.get("evidence.json")).at("/tools/0/raw_absent_reason").asText())
                    .startsWith("Removed by retention on ");
        }

        @Test
        @DisplayName("deleting the target deletes its scans' evidence")
        void deletionTakesTheEvidence() throws Exception {
            assertThat(evidence.findByScanIdOrderByIdAsc(scan)).isNotEmpty();

            mvc.perform(authenticated(delete("/api/v1/repositories/" + repository), asAdmin()))
                    .andExpect(status().isNoContent());

            assertThat(evidence.findByScanIdOrderByIdAsc(scan)).isEmpty();
        }
    }

    // ------------------------------------------------------------------ helpers

    private static String provenanceOf(long id) {
        return "/api/v1/scans/" + id + "/provenance";
    }

    private static String evidenceOf(long id) {
        return "/api/v1/scans/" + id + "/evidence";
    }

    private byte[] download(String token) throws Exception {
        return download(token, scan);
    }

    private byte[] download(String token, long id) throws Exception {
        MvcResult result = mvc.perform(authenticated(get(evidenceOf(id)), token)).andExpect(status().isOk()).andReturn();
        assertThat(result.getResponse().getContentType()).isEqualTo("application/zip");
        assertThat(result.getResponse().getHeader("Content-Disposition")).startsWith("attachment")
                .contains("vectispire-scan-" + id + "-evidence.zip");
        return result.getResponse().getContentAsByteArray();
    }

    private void assertNotFound(ResultActions result) throws Exception {
        assertThat(detailOf(result.andExpect(status().isNotFound()).andReturn())).isEqualTo("Scan not found.");
    }

    private long repository() {
        RepositoryEntity entity = new RepositoryEntity();
        entity.setUrl("https://example.invalid/evidence-" + System.nanoTime() + ".git");
        entity.setName("evidence-" + System.nanoTime());
        entity.setBranch("main");
        return repositories.save(entity).getId();
    }

    private long scanOf(long repositoryId, String sbom) {
        ScanEntity entity = new ScanEntity();
        entity.setRepoId(repositoryId);
        entity.setStatus(ScanStatus.COMPLETED.wireName());
        entity.setBranch("main");
        entity.setCreatedAt(Instant.now().truncatedTo(ChronoUnit.MILLIS));
        entity.setSbom(sbom);
        return scans.save(entity).getId();
    }

    /** Writes the evidence as the dispatcher does, in the scan's writing transaction. */
    private void record(long scanId, Optional<ScanEvidence> reported) {
        new TransactionTemplate(transactions).executeWithoutResult(status -> {
            ScanEntity entity = scans.findById(scanId).orElseThrow();
            store.record(entity, reported);
            scans.save(entity);
        });
    }

    /** A run as an executor reports it, its output kept by the executor's own code. */
    private static ScanEvidence.ToolRun run(EvidenceTool tool, String output, Optional<Integer> exitCode) {
        EvidenceRaw.Kept kept = EvidenceRaw.keep(tool, output);
        Instant started = Instant.parse("2026-12-01T10:00:00Z");
        com.fasterxml.jackson.databind.node.ObjectNode details =
                com.fasterxml.jackson.databind.node.JsonNodeFactory.instance.objectNode();
        if (tool == EvidenceTool.GRYPE) {
            details.put("databaseGeneration", "gen-1");
        }
        return new ScanEvidence.ToolRun(tool.wireName(), "example/" + tool.wireName() + ":1", Optional.of(DIGEST),
                Optional.of("v-" + tool.wireName()), started, started.plusSeconds(5), exitCode, details, kept.gzip(),
                kept.sha256(), kept.bytes(), kept.absentReason());
    }

    private String key(Map<String, Object> body) throws Exception {
        return json.readTree(mvc.perform(authenticated(post("/api/v1/api-keys"), asAdmin())
                        .contentType(MediaType.APPLICATION_JSON).content(write(body)))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).path("secret").asText();
    }

    private static Map<String, byte[]> unzip(byte[] zip) throws Exception {
        Map<String, byte[]> parts = new LinkedHashMap<>();
        try (ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(zip))) {
            for (ZipEntry entry = in.getNextEntry(); entry != null; entry = in.getNextEntry()) {
                parts.put(entry.getName(), in.readAllBytes());
            }
        }
        return parts;
    }

    private List<AuditLogEntity> entries(String operation) {
        return auditLog.findAll().stream().filter(entry -> operation.equals(entry.getOperationType())).toList();
    }

    private void exportTo(String endpoint) throws Exception {
        settings.set(Setting.SIEM_ALLOW_PRIVATE_DESTINATION, "true");
        mvc.perform(authenticated(put("/api/v1/siem/config"), asAdmin())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"enabled": true, "protocol": "SYSLOG_UDP", "endpoint": "%s", "minSeverity": "LOW"}"""
                                .formatted(endpoint)))
                .andExpect(status().isOk());
        outbox.deleteAll();
    }

    private List<JsonNode> queued(String eventType) {
        List<JsonNode> events = new ArrayList<>();
        outbox.findAll().stream()
                .filter(row -> SiemEvents.TYPE.equals(row.getMessageType()))
                .forEach(row -> {
                    try {
                        JsonNode event = json.readTree(row.getPayload());
                        if (event.path("eventType").asText().equals(eventType)) {
                            events.add(event);
                        }
                    } catch (Exception unreadable) {
                        throw new IllegalStateException(unreadable);
                    }
                });
        return events;
    }
}
