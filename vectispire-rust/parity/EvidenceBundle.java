// Golden documents for the certified evidence bundle (GET /api/v1/compliance/evidence-bundle.zip, a CI/CD
// contract): `manifest.json` — vectispire-common's `EvidenceBundleManifest` record copied verbatim — and the lines of
// `02_immutable_audit_log.jsonl` — vectispire-core's `AuditLogEntity`, its fields and getters copied verbatim (the JPA
// annotations dropped) — each written by the bundle's own mapper, as `EvidenceVaultService` builds it:
//
//   new ObjectMapper().registerModule(new JavaTimeModule())
//       .enable(SerializationFeature.INDENT_OUTPUT).disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
//
// Needs Jackson 2 (databind, core, annotations, datatype-jsr310) — the control plane's:
//   J=~/.gradle/wrapper/dists/gradle-9.7.0-bin/*/gradle-9.7.0/lib
//   java -cp "$J/jackson-databind-2.22.0.jar:$J/jackson-core-2.22.0.jar:$J/jackson-annotations-2.22.jar:$J/jackson-datatype-jsr310-2.22.0.jar" \
//       vectispire-rust/parity/EvidenceBundle.java
// Prints Rust constants to paste into vectispire-domain/tests/java_parity_bundle.rs.
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import java.time.Instant;
import java.util.*;

public class EvidenceBundle {

    public record EvidenceBundleManifest(
            String version,
            Instant generatedAt,
            String generatedBy,
            String auditChainStatus,
            Long totalAuditLogEntries,
            List<EvidenceFileEntry> files,
            List<WithheldSection> withheld) {

        public EvidenceBundleManifest {
            files = List.copyOf(files);
            withheld = List.copyOf(withheld);
        }

        public record WithheldSection(String path, String reason) {}

        public record EvidenceFileEntry(
                String path,
                String description,
                long sizeBytes,
                String sha256) {}
    }

    public static class AuditLogEntity {
        private UUID id;
        private String description;
        private String operationType;
        private String resourceId;
        private Instant timestamp;
        private String userId;
        private String ipAddress;
        private String userAgent;
        private String previousHash;
        private String entryHash;

        public UUID getId() { return id; }
        public void setId(UUID id) { this.id = id; }
        public String getDescription() { return description; }
        public void setDescription(String description) { this.description = description; }
        public String getOperationType() { return operationType; }
        public void setOperationType(String operationType) { this.operationType = operationType; }
        public String getResourceId() { return resourceId; }
        public void setResourceId(String resourceId) { this.resourceId = resourceId; }
        public Instant getTimestamp() { return timestamp; }
        public void setTimestamp(Instant timestamp) { this.timestamp = timestamp; }
        public String getUserId() { return userId; }
        public void setUserId(String userId) { this.userId = userId; }
        public String getIpAddress() { return ipAddress; }
        public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }
        public String getUserAgent() { return userAgent; }
        public void setUserAgent(String userAgent) { this.userAgent = userAgent; }
        public String getPreviousHash() { return previousHash; }
        public void setPreviousHash(String previousHash) { this.previousHash = previousHash; }
        public String getEntryHash() { return entryHash; }
        public void setEntryHash(String entryHash) { this.entryHash = entryHash; }
    }

    static final ObjectMapper JSON = new ObjectMapper()
            .registerModule(new JavaTimeModule())
            .enable(SerializationFeature.INDENT_OUTPUT)
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);

    public static void main(String[] args) throws Exception {
        List<EvidenceBundleManifest> manifests = List.of(
                new EvidenceBundleManifest("1.5", Instant.parse("2026-06-15T12:00:00Z"), "alice", "VERIFIED_INTACT", 42L,
                        List.of(
                                new EvidenceBundleManifest.EvidenceFileEntry("00_vectispire_public_key.pub",
                                        "Vectispire ECDSA P-256 public key, for convenience only", 178,
                                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
                                new EvidenceBundleManifest.EvidenceFileEntry("04_attestations/scan_7_not_attested.txt",
                                        "Why scan 7 carries no attestation", 0,
                                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")),
                        List.of()),
                new EvidenceBundleManifest("1.5", Instant.parse("2026-06-15T12:00:00.123456Z"), "bob (API key ci)",
                        "CHAIN_INTEGRITY_COMPROMISED", null, List.of(),
                        List.of(new EvidenceBundleManifest.WithheldSection("02_immutable_audit_log.jsonl",
                                        "The audit trail records every account's actions — \"quoted\" \\ \u001f é"),
                                new EvidenceBundleManifest.WithheldSection("14_compliance_progression.json", "x"))),
                new EvidenceBundleManifest("1.5", Instant.parse("2026-01-01T00:00:00.100Z"), "ciso@vectispire.internal",
                        "VERIFIED_INTACT", 0L, List.of(), List.of()));
        System.out.println("pub const MANIFESTS: &[&str] = &[");
        for (EvidenceBundleManifest m : manifests) {
            System.out.println("    " + q(JSON.writeValueAsString(m)) + ",");
        }
        System.out.println("];");

        AuditLogEntity full = new AuditLogEntity();
        full.setId(UUID.fromString("0b9c4e5f-1a2b-4c3d-8e9f-0123456789ab"));
        full.setDescription("Certified Audit Evidence Bundle exported");
        full.setOperationType("REPORT_EXPORTED");
        full.setResourceId("evidence_vault");
        full.setTimestamp(Instant.parse("2026-06-15T12:00:00.123456Z"));
        full.setUserId("alice (API key ci)");
        full.setIpAddress("10.0.0.7");
        full.setUserAgent("curl/8 \"x\" \u0001");
        full.setPreviousHash("a".repeat(64));
        full.setEntryHash("b".repeat(64));
        AuditLogEntity sparse = new AuditLogEntity();
        sparse.setId(UUID.fromString("00000000-0000-0000-0000-000000000001"));
        sparse.setDescription("Répertoire « api » — ajouté");
        sparse.setOperationType("SETTING_UPDATED");
        sparse.setResourceId("1");
        sparse.setTimestamp(Instant.parse("2026-01-01T00:00:00Z"));
        System.out.println("pub const AUDIT_LINES: &[&str] = &[");
        for (AuditLogEntity e : List.of(full, sparse)) {
            System.out.println("    " + q(JSON.writeValueAsString(e)) + ",");
        }
        System.out.println("];");
    }

    static String q(String s) {
        StringBuilder b = new StringBuilder("\"");
        s.codePoints().forEach(cp -> {
            if (cp == '"' || cp == '\\') b.append('\\').appendCodePoint(cp);
            else if (cp == '\n') b.append("\\n");
            else if (cp >= 0x20 && cp < 0x7f) b.appendCodePoint(cp);
            else b.append(String.format("\\u{%x}", cp));
        });
        return b.append('"').toString();
    }
}
