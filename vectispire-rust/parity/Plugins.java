// Golden vectors for the plugin manifest: its normalization and its digest, by the JVM's own String.strip,
// isBlank, EnumSet, TreeSet and regex. The logic below is copied from vectispire-common's PluginManifest,
// PluginSignature, Language.fromWireName and Digests.sha256Fields (SHA-256 from the JDK rather than
// BouncyCastle: the same standard) — JDK only, no classpath.
//
// Writes vectispire-domain/tests/golden/plugin_manifests.jsonl (parity/Jsonl.java), one case per line, named by
// what it shows: `manifest`, the manifest as Jackson would read it (JSON, embedded as written), `digest`, and
// `written`, the normalized manifest in the form Jackson writes it (record components, nulls written, languages in
// enum order, exit codes sorted). Regenerate: java vectispire-rust/parity/Plugins.java
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.regex.*;
import java.util.stream.*;

public class Plugins {
    static final Jsonl OUT = new Jsonl("vectispire-domain", "plugin_manifests.jsonl");

    enum Language {
        APEX("apex"), BASH("bash"), C("c"), CLOJURE("clojure"), CSHARP("csharp"), DOCKERFILE("dockerfile"),
        ELIXIR("elixir"), GO("go"), HTML("html"), JAVA("java"), JAVASCRIPT("javascript"), JSON("json"),
        KOTLIN("kotlin"), OCAML("ocaml"), PHP("php"), PYTHON("python"), RUBY("ruby"), RUST("rust"),
        SCALA("scala"), SOLIDITY("solidity"), SWIFT("swift"), TERRAFORM("terraform"), TYPESCRIPT("typescript"),
        YAML("yaml");

        final String wireName;

        Language(String wireName) {
            this.wireName = wireName;
        }

        String wireName() {
            return wireName;
        }

        // Language.fromJson / fromWireName.
        static Language fromJson(String value) {
            String normalized = value.trim().toLowerCase(Locale.ROOT);
            return Arrays.stream(values()).filter(l -> l.wireName.equals(normalized)).findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("Unknown language \"" + value + "\""));
        }
    }

    // PluginSignature: its compact constructor and digestFields, as written.
    record PluginSignature(String identity, String issuer, String publicKey) {
        PluginSignature {
            identity = identity == null || identity.isBlank() ? null : identity.strip();
            issuer = issuer == null || issuer.isBlank() ? null : issuer.strip();
            publicKey = publicKey == null || publicKey.isBlank()
                    ? null
                    : publicKey.replace("\r\n", "\n").replace('\r', '\n').strip() + "\n";
        }

        List<String> digestFields() {
            return List.of("signature/" + (publicKey != null ? "key" : "keyless"),
                    identity == null ? "" : identity,
                    issuer == null ? "" : issuer,
                    publicKey == null ? "" : publicKey);
        }
    }

    // PluginManifest: its compact constructor and digest(), as written.
    record PluginManifest(String id, String name, String image, Set<Language> languages, List<String> arguments,
            String output, Set<Integer> exitCodes, boolean network, String networkJustification,
            Integer timeoutSeconds, PluginSignature signature, String schemaVersion) {

        static final Pattern VERSION = Pattern.compile("(0|[1-9][0-9]{0,3})\\.(0|[1-9][0-9]{0,3})");

        PluginManifest {
            languages = languages == null || languages.isEmpty()
                    ? Set.of()
                    : Collections.unmodifiableSet(EnumSet.copyOf(languages));
            arguments = arguments == null ? List.of() : Collections.unmodifiableList(new ArrayList<>(arguments));
            exitCodes = exitCodes == null || exitCodes.isEmpty()
                    ? Set.of(0)
                    : Collections.unmodifiableSet(new TreeSet<>(exitCodes));
            output = output == null || output.isBlank() ? "results.sarif" : output.strip();
            id = id == null ? null : id.strip();
            name = name == null ? null : name.strip();
            image = image == null ? null : image.strip();
            networkJustification = networkJustification == null || networkJustification.isBlank()
                    ? null
                    : networkJustification.strip();
            schemaVersion = schemaVersion == null || schemaVersion.isBlank() ? "1.0" : schemaVersion.strip();
        }

        String digest() throws Exception {
            List<String> fields = new ArrayList<>(Arrays.asList(
                    "vectispire-plugin-manifest/1",
                    id,
                    name,
                    image,
                    languages.stream().map(Language::wireName).sorted().collect(Collectors.joining(",")),
                    String.join("\u001f", arguments),
                    output,
                    exitCodes.stream().sorted().map(String::valueOf).collect(Collectors.joining(",")),
                    network ? "network" : "no-network",
                    networkJustification,
                    timeoutSeconds == null ? "" : String.valueOf(timeoutSeconds)));
            if (signature != null) {
                fields.addAll(signature.digestFields());
            }
            Matcher matcher = VERSION.matcher(schemaVersion);
            if (!matcher.matches() || Integer.parseInt(matcher.group(1)) != 1) {
                fields.add("schema_version " + schemaVersion);
            }
            return sha256Fields(fields.toArray(String[]::new));
        }
    }

    static String sha256Fields(String... fields) throws Exception {
        StringBuilder joined = new StringBuilder();
        for (int i = 0; i < fields.length; i++) {
            if (i > 0) {
                joined.append('\0');
            }
            joined.append(fields[i] == null ? "" : fields[i]);
        }
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(joined.toString().getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(hash);
    }

    // ---------------------------------------------------------------- JSON, ASCII only

    static String json(Object value) {
        if (value == null) {
            return "null";
        }
        if (value instanceof String s) {
            StringBuilder out = new StringBuilder("\"");
            for (char c : s.toCharArray()) {
                if (c == '"' || c == '\\') {
                    out.append('\\').append(c);
                } else if (c < 0x20 || c > 0x7e) {
                    out.append(String.format("\\u%04x", (int) c));
                } else {
                    out.append(c);
                }
            }
            return out.append('"').toString();
        }
        if (value instanceof Language l) {
            return json(l.wireName());
        }
        if (value instanceof Collection<?> c) {
            return c.stream().map(Plugins::json).collect(Collectors.joining(",", "[", "]"));
        }
        if (value instanceof Map<?, ?> m) {
            return m.entrySet().stream().map(e -> json(e.getKey()) + ":" + json(e.getValue()))
                    .collect(Collectors.joining(",", "{", "}"));
        }
        if (value instanceof PluginSignature s) {
            return json(ordered("identity", s.identity(), "issuer", s.issuer(), "public_key", s.publicKey()));
        }
        return String.valueOf(value);
    }

    static Map<String, Object> ordered(Object... pairs) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            map.put((String) pairs[i], pairs[i + 1]);
        }
        return map;
    }

    // ---------------------------------------------------------------- the cases

    static final String IMAGE = "registry.acme.internal/sec/acme-lint@sha256:" + "a".repeat(64);
    static final String KEY = "-----BEGIN PUBLIC KEY-----\n"
            + "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEhm3H+258usrgldBUFUFN9WFtNT21\n"
            + "IV1MQgw1S41uz9HTMzDeHNZ9+PsTOW6xznu1CIrVOSLBcsTdCfoM911hVg==\n"
            + "-----END PUBLIC KEY-----\n";

    /** One manifest as Jackson would receive it: every field present, a null where it is absent. */
    static void emit(String label, String id, String name, String image, List<String> languages, List<String> arguments,
            String output, List<Integer> exitCodes, Boolean network, String justification, Integer timeout,
            Map<String, Object> signature, String schemaVersion) throws Exception {
        Map<String, Object> input = ordered("id", id, "name", name, "image", image, "languages", languages,
                "arguments", arguments, "output", output, "exit_codes", exitCodes, "network", network,
                "network_justification", justification, "timeout_seconds", timeout, "signature", signature,
                "schema_version", schemaVersion);
        PluginManifest manifest = new PluginManifest(id, name, image,
                languages == null ? null : languages.stream().map(Language::fromJson).collect(Collectors.toSet()),
                arguments, output, exitCodes == null ? null : new LinkedHashSet<>(exitCodes),
                network != null && network, justification, timeout,
                signature == null ? null : new PluginSignature((String) signature.get("identity"),
                        (String) signature.get("issuer"), (String) signature.get("public_key")),
                schemaVersion);
        Map<String, Object> written = ordered("id", manifest.id(), "name", manifest.name(), "image", manifest.image(),
                "languages", manifest.languages(), "arguments", manifest.arguments(), "output", manifest.output(),
                "exit_codes", manifest.exitCodes(), "network", manifest.network(),
                "network_justification", manifest.networkJustification(), "timeout_seconds", manifest.timeoutSeconds(),
                "signature", manifest.signature(), "schema_version", manifest.schemaVersion());
        OUT.add(label, "manifest", Jsonl.raw(json(input)), "digest", manifest.digest(), "written", Jsonl.raw(json(written)));
    }

    static Map<String, Object> signature(String identity, String issuer, String key) {
        return ordered("identity", identity, "issuer", issuer, "public_key", key);
    }

    public static void main(String[] args) throws Exception {
        List<String> arguments = List.of("--sarif", "{output}", "{source}");
        emit("PluginManifestTest.manifest(): its digest is pinned there as the 0.11 agent's",
                "acme-lint", "ACME house rules", IMAGE, List.of("java", "kotlin"), arguments, "results.sarif",
                List.of(0), false, null, 600, null, null);
        emit("the languages written in another order, another case, with spaces",
                "acme-lint", "ACME house rules", IMAGE, List.of(" Kotlin", "JAVA ", "java"), arguments, "results.sarif",
                List.of(0), false, null, 600, null, "1.0");
        emit("a later minor hashes as 1.0",
                "acme-lint", "ACME house rules", IMAGE, List.of("java", "kotlin"), arguments, "results.sarif",
                List.of(0), false, null, 600, null, "1.4");
        emit("another major enters the digest",
                "acme-lint", "ACME house rules", IMAGE, List.of("java", "kotlin"), arguments, "results.sarif",
                List.of(0), false, null, 600, null, "2.0");
        emit("not MAJOR.MINOR enters the digest", "acme-lint", "ACME house rules", IMAGE, List.of("java"), arguments,
                null, null, null, null, null, null, "1.0.1");
        emit("a leading zero is not MAJOR.MINOR", "acme-lint", "X", IMAGE, List.of("java"), List.of(), null, null,
                null, null, null, null, "01.0");
        emit("five digits are not MAJOR.MINOR", "acme-lint", "X", IMAGE, List.of("java"), List.of(), null, null,
                null, null, null, null, "1.10000");
        emit("four digits are", "acme-lint", "X", IMAGE, List.of("java"), List.of(), null, null,
                null, null, null, null, "1.9999");
        emit("Arabic-Indic digits are not [0-9]", "acme-lint", "X", IMAGE, List.of("java"), List.of(), null, null,
                null, null, null, null, "١.0");
        emit("a version stripped, then read", "acme-lint", "X", IMAGE, List.of("java"), List.of(), null, null,
                null, null, null, null, " \t2.0 ");
        emit("a blank version is 1.0", "acme-lint", "X", IMAGE, List.of("java"), List.of(), null, null,
                null, null, null, null, " \u001f ");
        emit("every default: no languages, no arguments, no output, no exit codes, no network",
                "x1", "X", IMAGE, null, null, null, null, null, null, null, null, null);
        emit("empty collections take the same defaults", "x1", "X", IMAGE, List.of(), List.of(), "   ", List.of(),
                false, "   ", null, null, "");
        emit("no id, name nor image", null, null, null, List.of("go"), List.of(), null, null, null, null, null, null, null);
        emit("exit codes deduplicated and sorted as numbers", "x1", "X", IMAGE, List.of("go", "c", "bash"),
                List.of("a b", "c"), "out.sarif", List.of(10, 2, -1, 2, 255, 0), false, null, 10, null, null);
        emit("Java's strip: U+00A0 kept, U+001F and U+2003 removed",
                " acme ", "\u001f name  ", " 　" + IMAGE + " ", List.of("yaml"),
                List.of(" kept as written ", ""), " ", List.of(1), false, null, null, null, null);
        emit("an output stripped", "x1", "X", IMAGE, List.of("rust"), List.of(), " \tfindings.sarif\n", null, false,
                null, null, null, null);
        emit("the network, justified", "acme-lint", "ACME house rules", IMAGE, List.of("java", "kotlin"), arguments,
                "results.sarif", List.of(0), true, "  reaches the internal Maven mirror to resolve types \n", 600, null,
                null);
        emit("the network without a justification", "acme-lint", "ACME house rules", IMAGE, List.of("java", "kotlin"),
                arguments, "results.sarif", List.of(0), true, null, 600, null, null);
        emit("two arguments are not one with a space", "acme-lint", "ACME house rules", IMAGE, List.of("java", "kotlin"),
                List.of("--sarif {output}", "{source}"), "results.sarif", List.of(0), false, null, 600, null, null);
        emit("a script's newlines and tabs", "x1", "X", IMAGE, List.of("bash"), List.of("sh", "-c", "set -e\n\tlint ."),
                null, null, false, null, 900, null, null);
        emit("non-ASCII text", "x1", "Règles maison 中文 😀", IMAGE, List.of("python"), List.of("--note=é"), null,
                null, false, null, null, null, null);
        emit("a keyless signer, stripped", "acme-lint", "ACME house rules", IMAGE, List.of("java", "kotlin"), arguments,
                "results.sarif", List.of(0), false, null, 600,
                signature(" https://github.com/acme/lint/.github/workflows/release.yml@refs/tags/v1 ",
                        "https://token.actions.githubusercontent.com\n", null), null);
        emit("a key signer, its line endings made \\n and one newline at the end", "acme-lint", "ACME house rules",
                IMAGE, List.of("java", "kotlin"), arguments, "results.sarif", List.of(0), false, null, 600,
                signature(null, null, "\r\n" + KEY.replace("\n", "\r\n") + "\r\r"), null);
        emit("the key as PluginsRoutesTest registers it", "acme-lint", "ACME house rules", IMAGE,
                List.of("java", "kotlin"), arguments, "results.sarif", List.of(0, 1), false, null, 600,
                signature(null, null, KEY), null);
        emit("a key with a lone carriage return", "x1", "X", IMAGE, List.of("go"), List.of(), null, null, false, null,
                null, signature("  ", "", "a\rb"), null);
        emit("a signature with nothing in it is still a keyless signature", "x1", "X", IMAGE, List.of("go"), List.of(),
                null, null, false, null, null, signature(null, " ", null), null);
        emit("a signer and another major", "x1", "X", IMAGE, List.of("go"), List.of(), null, null, false, null, null,
                signature("id", "https://issuer", null), "3.1");
        OUT.close();
    }
}
