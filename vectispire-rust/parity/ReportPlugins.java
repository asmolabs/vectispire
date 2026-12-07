// Golden vectors for the report plugin manifest's digest — what an approval, a run and a document's
// provenance name, stored as t_report_plugin_manifest.digest — by the JVM's own String.strip, isBlank,
// String.valueOf and String.join. The logic is copied from vectispire-common's ReportPluginManifest (its
// compact constructor and digest()), PluginSignature (its compact constructor and digestFields()) and
// Digests.sha256Fields (SHA-256 from the JDK rather than BouncyCastle: the same standard) — JDK only.
//
// Each case prints, as a Rust tuple: the manifest's members as Jackson would read them (JSON) and its digest.
// Regenerate: java vectispire-rust/parity/ReportPlugins.java
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

public class ReportPlugins {

    static String strippedOrNull(String value) {
        return value == null || value.isBlank() ? null : value.strip();
    }

    record Signature(String identity, String issuer, String publicKey) {
        Signature {
            identity = strippedOrNull(identity);
            issuer = strippedOrNull(issuer);
            publicKey = publicKey == null || publicKey.isBlank()
                    ? null
                    : publicKey.replace("\r\n", "\n").replace('\r', '\n').strip() + "\n";
        }

        List<String> digestFields() {
            String form = publicKey != null ? "key" : "keyless";
            return List.of("signature/" + form, identity == null ? "" : identity, issuer == null ? "" : issuer,
                    publicKey == null ? "" : publicKey);
        }
    }

    record Manifest(String id, String name, String image, Integer exportSchema, List<String> arguments, String output,
            String mediaType, Long maxOutputBytes, Integer timeoutSeconds, Signature signature) {
        Manifest {
            id = id == null ? null : id.strip();
            name = name == null ? null : name.strip();
            image = image == null ? null : image.strip();
            arguments = arguments == null ? List.of() : List.copyOf(arguments);
            output = output == null || output.isBlank() ? null : output.strip();
            maxOutputBytes = maxOutputBytes == null ? 20L * 1024 * 1024 : maxOutputBytes;
            timeoutSeconds = timeoutSeconds == null ? 120 : timeoutSeconds;
            mediaType = mediaType == null ? null : mediaType.strip().toLowerCase(Locale.ROOT);
        }

        String digest() throws Exception {
            List<String> fields = new ArrayList<>(Arrays.asList(
                    "vectispire-report-plugin-manifest/1", id, name, image, String.valueOf(exportSchema),
                    String.join("\u001f", arguments), output, mediaType, String.valueOf(maxOutputBytes),
                    String.valueOf(timeoutSeconds)));
            fields.addAll(signature.digestFields());
            StringBuilder joined = new StringBuilder();
            for (int i = 0; i < fields.size(); i++) {
                if (i > 0) {
                    joined.append('\0');
                }
                joined.append(fields.get(i) == null ? "" : fields.get(i));
            }
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(joined.toString().getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (byte b : digest) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        }
    }

    static String json(String value) {
        if (value == null) {
            return "null";
        }
        StringBuilder out = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20 || c > 0x7e) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.append('"').toString();
    }

    static String rust(String value) {
        StringBuilder out = new StringBuilder("r#\"");
        out.append(value);
        return out.append("\"#").toString();
    }

    static void print(String id, String name, String image, Integer exportSchema, List<String> arguments,
            String output, String mediaType, Long max, Integer timeout, String identity, String issuer, String key)
            throws Exception {
        Manifest manifest = new Manifest(id, name, image, exportSchema, arguments, output, mediaType, max, timeout,
                new Signature(identity, issuer, key));
        StringBuilder members = new StringBuilder("{");
        members.append("\"id\":").append(json(id)).append(",\"name\":").append(json(name)).append(",\"image\":")
                .append(json(image)).append(",\"export_schema\":").append(exportSchema);
        if (arguments != null) {
            members.append(",\"arguments\":[");
            for (int i = 0; i < arguments.size(); i++) {
                members.append(i > 0 ? "," : "").append(json(arguments.get(i)));
            }
            members.append("]");
        }
        members.append(",\"output\":").append(json(output)).append(",\"media_type\":").append(json(mediaType));
        if (max != null) {
            members.append(",\"max_output_bytes\":").append(max);
        }
        if (timeout != null) {
            members.append(",\"timeout_seconds\":").append(timeout);
        }
        members.append(",\"signature\":{\"identity\":").append(json(identity)).append(",\"issuer\":")
                .append(json(issuer)).append(",\"public_key\":").append(json(key)).append("}}");
        System.out.println("    (" + rust(members.toString()) + ", \"" + manifest.digest() + "\"),");
    }

    public static void main(String[] args) throws Exception {
        String image = "registry.acme.internal/reports/xlsx@sha256:" + "c".repeat(64);
        String key = "-----BEGIN PUBLIC KEY-----\r\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\r\n-----END PUBLIC KEY-----\r\n";
        print("acme-xlsx", "ACME workbook", image, 1, List.of("--in", "{input}/export.json", "--out", "{output}/r.xlsx"),
                "r.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", null, null,
                "https://github.com/acme/r/.github/workflows/release.yml@refs/tags/v1",
                "https://token.actions.githubusercontent.com", null);
        print("  acme-pdf ", " Rapport — sécurité ", image, 1, null, " report.PDF ", " Application/PDF ", 1024L, 300,
                null, null, key);
        print("multi-line", "Lines", image, 2, List.of("sh", "-c", "echo a\n\tb"), "out.txt", "text/plain",
                50L * 1024 * 1024, 10, "me@example.com", "https://issuer.example", null);
    }
}
