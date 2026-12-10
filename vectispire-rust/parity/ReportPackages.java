// Golden values for a report's package (decision 0035 §3): the in-toto statement `ReportPackage.sign` hands the
// platform's key, the DSSE envelope it writes as `provenance.json`, and the package's entries — Java's own
// `ReportProvenance`, `ReportPackage`, `DsseEnvelope` and `DocumentZip`, compiled from vectispire-common, written by
// the control plane's mapper (`CoreConfiguration.objectMapper`: JavaTimeModule, Jdk8Module, dates as text, nulls
// written).
//
// ECDSA is randomized on the JVM, so the signer here is a fixed one (`ReportPackage.Signer` is a functional
// interface): the envelope carries the statement's real base64 and a fixed signature, and every byte is then
// comparable. That the real key's signature verifies is cosign's to say (vectispire-scanning/tests/docker.rs).
// The zip around the entries is not compared: zlib and miniz_oxide deflate alike-valid, different streams.
//
// Not JDK-only: vectispire-common's classes and Jackson 2 (the control plane's, from Gradle's distribution).
//   J=$(ls -d ~/.gradle/wrapper/dists/gradle-*/*/gradle-*/lib | head -1)
//   CP="$J/jackson-databind-2.22.3.jar:$J/jackson-core-2.22.3.jar:$J/jackson-annotations-2.22.jar:$J/jackson-datatype-jsr310-2.22.3.jar:$J/jackson-datatype-jdk8-2.22.3.jar"
//   R=vectispire-java/vectispire-common/src/main/java/com/asmolabs/vectispire/common/domain
//   javac -nowarn -proc:none -d /tmp/report-packages -cp "$CP" \
//       $R/reportplugins/ReportProvenance.java $R/reportplugins/ReportPackage.java $R/attestation/DsseEnvelope.java \
//       $R/checklists/DocumentZip.java $R/crypto/Digests.java
//   java -Duser.language=en -Duser.country=US -cp "/tmp/report-packages:$CP" vectispire-rust/parity/ReportPackages.java
// Prints Rust constants to paste into crates/vectispire-domain/tests/java_parity_report.rs.
import com.asmolabs.vectispire.common.domain.attestation.DsseEnvelope;
import com.asmolabs.vectispire.common.domain.reportplugins.ReportPackage;
import com.asmolabs.vectispire.common.domain.reportplugins.ReportProvenance;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.datatype.jdk8.Jdk8Module;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class ReportPackages {

    static final ObjectMapper JSON = JsonMapper.builder()
            .addModule(new JavaTimeModule())
            .addModule(new Jdk8Module())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .build();

    static String sha256(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    static void print(String name, String value) {
        System.out.println("pub const " + name + ": &str = r#\"" + value + "\"#;");
    }

    static void one(String tag, String outputName, byte[] output, ReportProvenance.Predicate predicate)
            throws Exception {
        ReportProvenance provenance = ReportProvenance.of(predicate);
        byte[][] statement = new byte[1][];
        ReportPackage.Packed packed = ReportPackage.sign(outputName, output, provenance, (type, payload) -> {
            statement[0] = payload;
            return new DsseEnvelope(type, Base64.getEncoder().encodeToString(payload),
                    List.of(new DsseEnvelope.SignatureEntry("fixed-key-id", "c2lnbmF0dXJl")));
        }, JSON);
        print(tag + "_STATEMENT", new String(statement[0], StandardCharsets.UTF_8));
        try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(packed.content()))) {
            ZipEntry entry;
            int index = 0;
            while ((entry = zip.getNextEntry()) != null) {
                byte[] bytes = zip.readAllBytes();
                print(tag + "_ENTRY_" + index + "_NAME", entry.getName());
                print(tag + "_ENTRY_" + index, new String(bytes, StandardCharsets.UTF_8));
                index++;
            }
        }
    }

    public static void main(String[] args) throws Exception {
        byte[] csv = "export_sha256\nabc\n".getBytes(StandardCharsets.UTF_8);
        byte[] export = "{\"schema\":\"vectispire-project-export\"}".getBytes(StandardCharsets.UTF_8);
        String image = "ghcr.io/acme/reports@sha256:" + "a".repeat(64);
        // Keyless, a display name with an accent and a quote, every instant at the microsecond, a version.
        one("KEYLESS", "summary.csv", csv, new ReportProvenance.Predicate(
                new ReportProvenance.Run(7, Instant.parse("2026-06-01T12:00:00.123456Z"),
                        Instant.parse("2026-06-01T12:00:01Z"), Instant.parse("2026-06-01T12:00:02.5Z"),
                        Instant.parse("2026-06-01T12:00:09.000001Z")),
                new ReportProvenance.Project(12, "Caisse « Été » \"v2\""),
                new ReportProvenance.Requester(3, "Ada Lovelace"),
                new ReportProvenance.Plugin("acme-csv", "c".repeat(64), image, "sha256:" + "a".repeat(64),
                        new ReportProvenance.Signer(
                                "https://github.com/acme/reports/.github/workflows/release.yml@refs/tags/v1",
                                "https://token.actions.githubusercontent.com", null)),
                new ReportProvenance.Export("vectispire-project-export", "1.1", "export-1", sha256(export),
                        export.length),
                new ReportProvenance.Output("summary.csv", "text/csv", sha256(csv), csv.length),
                new ReportProvenance.Producer("1.0.0", "d".repeat(64)),
                ReportProvenance.CLAIM));
        // By key, no display name, no version: nulls are written, not omitted.
        byte[] text = "Checkout: 2 critical.\n".getBytes(StandardCharsets.UTF_8);
        one("BY_KEY", "summary.txt", text, new ReportProvenance.Predicate(
                new ReportProvenance.Run(8, Instant.parse("2026-06-01T12:00:00Z"),
                        Instant.parse("2026-06-01T12:00:00Z"), Instant.parse("2026-06-01T12:00:00Z"),
                        Instant.parse("2026-06-01T12:00:00Z")),
                new ReportProvenance.Project(13, "Payments"),
                new ReportProvenance.Requester(4, null),
                new ReportProvenance.Plugin("acme-text", "e".repeat(64), image, "sha256:" + "a".repeat(64),
                        new ReportProvenance.Signer(null, null, "f".repeat(64))),
                new ReportProvenance.Export("vectispire-project-export", "1.1", "export-2", sha256(export),
                        export.length),
                new ReportProvenance.Output("summary.txt", "text/plain", sha256(text), text.length),
                new ReportProvenance.Producer(null, "d".repeat(64)),
                ReportProvenance.CLAIM));
    }
}
