// Golden values for what the agent sends: the result body as the Java agent's own mapper writes it
// (VectispireAgentApplication.objectMapper — JsonMapper, JavaTimeModule, Jdk8Module, WRITE_DATES_AS_TIMESTAMPS
// off), Duration.toString() for the `duration` field, and ResultAttestation's Ed25519 signature of those exact
// bytes (BouncyCastle's Ed25519Signer, as vectispire-common signs).
//
// **Not JDK-only, unlike Golden.java**: the body is Jackson's to write, so Jackson writes it. The records below
// are copied from vectispire-common — their components in order and their Jackson annotations, nothing else
// (ScanArtifacts, PluginStep and its two enums, the four findings, SarifFinding, ApiEndpoint, ApiContract,
// ProjectManifest.Project, Severity, ApiVisibility, Language) — and ResultAttestation.message with Digests.sha256.
//
// Classpath (Maven Central, the versions gradle/libs.versions.toml pins for the agent):
//   com.fasterxml.jackson.core:jackson-core:2.22.4, jackson-databind:2.22.4, jackson-annotations:2.22,
//   com.fasterxml.jackson.datatype:jackson-datatype-jdk8:2.22.4, jackson-datatype-jsr310:2.22.4,
//   org.bouncycastle:bcprov-jdk18on:1.86
// Regenerate: java -cp "$JARS/*" vectispire-rust/parity/AgentWire.java
// (The 1.0 record — `evidence` last, V105 — was regenerated with Gradle 9.8.2's own Jackson 2.22.3 and BouncyCastle
// 1.85, `$GRADLE/lib/*:$GRADLE/lib/plugins/*`: a patch release apart, the same writer and the same Ed25519.)
// Each section prints Rust items to paste into crates/vectispire-agent/tests/java_parity.rs.
import com.fasterxml.jackson.annotation.*;
import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.json.JsonMapper;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.*;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

public class AgentWire {

    enum Severity { CRITICAL, HIGH, MEDIUM, LOW, NEGLIGIBLE, UNKNOWN }

    enum ApiVisibility { PUBLIC, INTERNAL, UNKNOWN }

    // Declaration order as Language.java's, which is EnumSet's — a subset suffices.
    enum Language {
        GO("go"), JAVA("java"), PYTHON("python");
        private final String wireName;
        Language(String w) { wireName = w; }
        @JsonValue public String wireName() { return wireName; }
    }

    record Project(String type, String version) {}
    record DependencyFinding(String identifier, Severity severity, String packageName, String installedVersion,
            String fixVersions, String description, String referenceUrl, String purl) {}
    record SecretFinding(String rule, String description, String file, int line, String fingerprint) {}
    record IacFinding(String checkId, String checkName, String file, int line, String guideline, String resource) {}
    record SastFinding(String ruleId, String category, Severity severity, String confidence, String file, int line,
            String message, String owaspCategory) {}
    record SarifFinding(String ruleId, Severity severity, String file, Integer line, String message) {}
    record ApiEndpoint(String method, String path, boolean authRequired, String authType, ApiVisibility visibility,
            String filePath, Integer lineNumber, String framework, String operationId, String summary, String tags) {
        // ApiEndpoint.isSensitivePath, copied: Jackson writes it as `sensitivePath`, after the components. Missing
        // from this copy at first, it was found by parity/Scanners.java, which runs the real record.
        public boolean isSensitivePath() {
            String lower = path.toLowerCase(java.util.Locale.ROOT);
            return lower.contains("/admin") || lower.contains("/actuator") || lower.contains("/debug")
                    || lower.contains("/internal") || lower.contains("/metrics") || lower.contains("/env")
                    || lower.contains("/health");
        }
    }
    record ApiContract(String contractPath, String format, String title, String version, int endpointsCount,
            List<String> declaredPaths) {}
    record Failure(String step, String reason) {}

    @JsonTypeInfo(use = JsonTypeInfo.Id.NAME, property = "state")
    @JsonSubTypes({
        @JsonSubTypes.Type(value = Produced.class, name = "produced"),
        @JsonSubTypes.Type(value = NotApplicable.class, name = "not_applicable"),
        @JsonSubTypes.Type(value = Absent.class, name = "absent"),
        @JsonSubTypes.Type(value = Refused.class, name = "refused")
    })
    sealed interface PluginStep permits Produced, NotApplicable, Absent, Refused {}

    enum Signature {
        VERIFIED("verified"), WAIVED("waived"), NOT_REQUIRED("not_required");
        private final String wireName;
        Signature(String w) { wireName = w; }
        @JsonValue public String wireName() { return wireName; }
    }

    enum Refusal {
        UNSIGNED("unsigned"), SIGNATURE_UNVERIFIED("signature_unverified"),
        REGISTRY_AUTHENTICATION_REQUIRED("registry_authentication_required");
        private final String wireName;
        Refusal(String w) { wireName = w; }
        @JsonValue public String wireName() { return wireName; }
    }

    record Produced(String pluginId, String manifestDigest, String toolName, String toolVersion,
            List<SarifFinding> findings, Signature signature) implements PluginStep {}
    record NotApplicable(String pluginId, String manifestDigest, Set<Language> languages) implements PluginStep {
        NotApplicable { languages = Collections.unmodifiableSet(EnumSet.copyOf(languages)); }
    }
    record Absent(String pluginId, String manifestDigest, String reason) implements PluginStep {}
    record Refused(String pluginId, String manifestDigest, Refusal refusal, String reason) implements PluginStep {}

    record ScanArtifacts(
            Optional<JsonNode> sbom,
            Optional<Project> project,
            Optional<Set<String>> languages,
            Optional<List<DependencyFinding>> dependencies,
            Optional<List<SecretFinding>> secrets,
            Optional<List<IacFinding>> iac,
            Optional<List<SastFinding>> sast,
            Optional<List<ApiEndpoint>> apiEndpoints,
            Optional<List<ApiContract>> apiContracts,
            List<PluginStep> plugins,
            List<Failure> failures,
            @JsonFormat(shape = JsonFormat.Shape.STRING) Duration duration,
            Optional<ScanEvidence> evidence) {}

    // vectispire-common's ScanEvidence (V105, decision 0049): the components in order; the compact constructors'
    // defaults are not needed for the values written below.
    record ScanEvidence(Optional<String> scannedCommit, Optional<String> imageDigest, List<ToolRun> tools) {}

    record ToolRun(
            String tool,
            String imageRef,
            Optional<String> imageDigest,
            Optional<String> toolVersion,
            java.time.Instant startedAt,
            java.time.Instant endedAt,
            Optional<Integer> exitCode,
            JsonNode details,
            Optional<byte[]> raw,
            Optional<String> rawSha256,
            Optional<Long> rawBytes,
            Optional<String> rawAbsentReason) {}

    static final ObjectMapper JSON = JsonMapper.builder()
            .addModule(new com.fasterxml.jackson.datatype.jsr310.JavaTimeModule())
            .addModule(new com.fasterxml.jackson.datatype.jdk8.Jdk8Module())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .build();

    static final String SEED = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
    static final long SCAN = 42;

    // Every value as a Rust string literal, `"` and `\` escaped and anything outside printable ASCII as a Rust code point escape:
    // a U+2028 typed raw into a source line is invisible to whoever reads it.
    static String raw(String s) {
        StringBuilder b = new StringBuilder("\"");
        s.codePoints().forEach(cp -> {
            if (cp == '"' || cp == '\\') b.append('\\').appendCodePoint(cp);
            else if (cp >= 0x20 && cp < 0x7f) b.appendCodePoint(cp);
            else b.append(String.format("\\u{%x}", cp));
        });
        return b.append('"').toString();
    }

    public static void main(String[] args) throws Exception {
        durations();
        bodies();
        failureSignature();
    }

    static void durations() {
        long[] millis = {0, 1, 999, 1000, 1001, 12_345, 60_000, 61_000, 3_600_000, 3_723_004, 86_400_000L * 2 + 5,
                -1, -500, -999, -1000, -1500, -61_001, -3_600_000, Long.MAX_VALUE, Long.MIN_VALUE};
        System.out.println("/// `Duration.ofMillis(m).toString()` on the JVM.");
        System.out.println("const DURATIONS: [(i64, &str); " + millis.length + "] = [");
        for (long m : millis) {
            String literal = m == Long.MIN_VALUE ? "i64::MIN" : m == Long.MAX_VALUE ? "i64::MAX" : Long.toString(m);
            System.out.println("    (" + literal + ", \"" + Duration.ofMillis(m) + "\"),");
        }
        System.out.println("];");
    }

    static void bodies() throws Exception {
        ScanArtifacts nothing = new ScanArtifacts(Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), List.of(),
                List.of(), null, Optional.empty());
        ScanArtifacts foundNothing = new ScanArtifacts(Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.of(List.of()), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), List.of(), List.of(new Failure("secrets", "gitleaks exited 2")), Duration.ofMillis(12_345),
                Optional.empty());
        JsonNode sbom = JSON.readTree("{\"artifacts\":[{\"name\":\"left-pad\",\"version\":\"1.3.0\",\"score\":2.50,"
                + "\"big\":10000000.0,\"tiny\":0.0001,\"count\":7,\"tags\":[\"a\",null,true]}],"
                + "\"source\":{\"type\":\"directory\",\"target\":\"/w\"},\"descriptor\":{\"name\":\"syft\"}}");
        ScanArtifacts full = new ScanArtifacts(
                Optional.of(sbom),
                Optional.of(new Project("maven", "1.2.0")),
                Optional.of(Set.of("java")),
                Optional.of(List.of(new DependencyFinding("CVE-2026-0001", Severity.HIGH, "left-pad", "1.3.0", "1.3.1",
                        "é \u0001 \"quoted\" back\\slash /   <tag>\ttab\nline", "https://nvd.example/CVE-2026-0001",
                        "pkg:npm/left-pad@1.3.0"),
                        new DependencyFinding(null, Severity.UNKNOWN, null, null, "", null, null, null))),
                Optional.of(List.of(new SecretFinding("aws-key", "AWS key", "src/a.env", 3, "fp-1"))),
                Optional.of(List.of(new IacFinding("CKV_1", "Open port", "main.tf", 0, null, "aws_sg.x"))),
                Optional.of(List.of(new SastFinding("py.eval", "security", Severity.CRITICAL, "LOW", "a.py", 12,
                        "eval of input", "A03:2021"))),
                Optional.of(List.of(new ApiEndpoint("GET", "/users/{id}", true, "bearer", ApiVisibility.PUBLIC,
                        "src/U.java", 40, "spring", "getUser", "One user", "users"),
                        new ApiEndpoint(null, "/", false, null, ApiVisibility.UNKNOWN, null, null, null, null, null, null))),
                Optional.of(List.of(new ApiContract("openapi.yaml", "openapi", "Users", "1.0", 2,
                        Arrays.asList("/users", null)))),
                List.of(
                        new Produced("licences", "d1g3st", "lic", "2.1", List.of(
                                new SarifFinding("L1", Severity.HIGH, "pom.xml", 4, "GPL"),
                                new SarifFinding("L2", null, null, null, null)), Signature.WAIVED),
                        new Produced("empty", "d2", null, null, List.of(), null),
                        new NotApplicable("go-only", "d3", EnumSet.of(Language.PYTHON, Language.GO)),
                        new Absent("crashed", "d4", "exit 2"),
                        new Refused("unsigned", "d5", Refusal.UNSIGNED, "no signer declared"),
                        new Refused("future", "d6", null, "a refusal this version does not name")),
                List.of(new Failure("iac", "checkov timed out")),
                Duration.ofMillis(3_723_004),
                Optional.of(new ScanEvidence(Optional.of("a".repeat(40)), Optional.empty(), List.of(
                        new ToolRun("grype", "anchore/grype:v0.87.0", Optional.of("sha256:" + "b".repeat(64)),
                                Optional.of("0.87.0"), java.time.Instant.parse("2026-12-01T10:00:00.123456Z"),
                                java.time.Instant.parse("2026-12-01T10:00:09Z"), Optional.of(0),
                                JSON.readTree("{\"databaseGeneration\":\"g\",\"redactedFields\":[\"x\"]}"),
                                Optional.of(new byte[] {31, (byte) 139, 8, 0, 1, 2, 3}), Optional.of("c".repeat(64)),
                                Optional.of(42L), Optional.empty()),
                        new ToolRun("checkov", "bridgecrew/checkov:3", Optional.empty(), Optional.empty(),
                                java.time.Instant.parse("2026-12-01T10:00:10Z"),
                                java.time.Instant.parse("2026-12-01T10:01:00.5Z"), Optional.empty(),
                                JSON.readTree("{}"), Optional.empty(), Optional.empty(), Optional.empty(),
                                Optional.of("The run did not complete; no output was read."))))));

        String[][] cases = {
                {"NOTHING", JSON.writeValueAsString(nothing)},
                {"FOUND_NOTHING", JSON.writeValueAsString(foundNothing)},
                {"FULL", JSON.writeValueAsString(full)},
        };
        for (String[] c : cases) {
            byte[] bytes = c[1].getBytes(StandardCharsets.UTF_8);
            System.out.println();
            System.out.println("/// Written by the Java agent's mapper (Jackson "
                    + com.fasterxml.jackson.databind.cfg.PackageVersion.VERSION + ").");
            System.out.println("const " + c[0] + ": &str = " + raw(c[1]) + ";");
            System.out.println("/// `ResultAttestation.sign(SEED, 42, " + c[0] + ")`, BouncyCastle.");
            System.out.println("const " + c[0] + "_SIGNED: &str = \"" + sign("vectispire:agent-result:v1", bytes) + "\";");
        }
    }

    // The failure report's body is the agent's own (Java writes it through `Map.of`, whose order is not fixed): the
    // JVM signs the exact bytes the Rust agent writes for it.
    static void failureSignature() throws Exception {
        String body = "{\"attempt\":2,\"reason\":\"The clone was refused: host key changed.\",\"kind\":\"permanent\"}";
        System.out.println();
        System.out.println("/// `ResultAttestation.signFailure(SEED, 42, FAILURE_BODY)`, BouncyCastle.");
        System.out.println("const FAILURE_BODY: &str = " + raw(body) + ";");
        System.out.println("const FAILURE_SIGNED: &str = \""
                + sign("vectispire:agent-failure:v1", body.getBytes(StandardCharsets.UTF_8)) + "\";");
    }

    // ResultAttestation.sign: sha256(context ‖ 0 ‖ scanId ‖ 0 ‖ sha256(body)), Ed25519 over it.
    static String sign(String context, byte[] body) throws Exception {
        byte[] message = sha256(context.getBytes(StandardCharsets.UTF_8), new byte[] {0},
                Long.toString(SCAN).getBytes(StandardCharsets.UTF_8), new byte[] {0}, sha256(body));
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, new Ed25519PrivateKeyParameters(Base64.getDecoder().decode(SEED), 0));
        signer.update(message, 0, message.length);
        return Base64.getEncoder().encodeToString(signer.generateSignature());
    }

    static byte[] sha256(byte[]... parts) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        for (byte[] p : parts) md.update(p);
        return md.digest();
    }
}
