// Golden values for what a scan's result writes on its row, by the JVM's own Duration.parse, Duration.toMillis,
// Double.toString, String.trim, toLowerCase(Locale.ROOT), String.substring and String ordering. The logic below
// is copied from vectispire-core's ScanDispatcher.failureSummary, ScanIngestor.downgradeLowConfidence,
// ExaminedTypes.write and DetectedLanguages.write, and vectispire-common's Language.fromWireName — JDK only,
// no classpath.
//
// Jackson is not on this classpath: how it reads the document is carried in scan_artifacts' tests, measured on
// Jackson 2.22.4 against the Java records themselves. Two things it does are JDK calls, and are here:
// `DurationDeserializer` hands a trimmed string to Duration.parse, and `JsonNode.toString()` writes a
// floating-point number with Double.toString.
//
// Each section writes a file of vectispire-domain/tests/golden/ (parity/Jsonl.java), read by tests/java_parity.rs:
// scan_durations, sbom_numbers, detected_languages, examined_types, failure_summaries and downgrades.
// Regenerate: java vectispire-rust/parity/Artifacts.java
import java.time.Duration;
import java.util.*;
import java.util.stream.*;

public class Artifacts {

    public static void main(String[] args) {
        durations();
        doubles();
        languages();
        examinedTypes();
        failureSummaries();
        downgrades();
    }

    static Jsonl golden(String name) { return new Jsonl("vectispire-domain", name); }

    // ---- Duration.parse(text).toMillis(), each of which throws for some texts: None.
    static final String[] DURATIONS = {
        "PT12.345S", "PT0S", "P0D", "PT1M", "PT1H30M", "PT1H1S", "P1D", "P2DT3H4M5.678S", "P1DT1H1M1.123456789S",
        "pt1s", "Pt1H", "pt1h", "PT1h1m1.5s", "PT1,5S", "PT1.S", "PT+1S", "+PT1S", "-PT1S", "PT-1S", "-PT-1S",
        "PT-1.5S", "PT+1.5S", "-PT-1.5S", "P-0DT-0.5S", "PT-0.5S", "PT0.0009S", "-PT0.0009S", "PT-0.000000001S",
        "PT1H-1S", "P-1DT1S", "-P1D", "P1Dt", "P1DT", "PT", "pt", "P", "p", "", "T1S", "PT1S2M", "PT1M1M", "PT.5S",
        "PT1.5", "P1W", "P1Y", "PT1.0000000001S", "PT1_0S", "PT٣S", "PT1 S", " PT1S", "PT1S ", "PTS", "PT-S",
        "PT1.1234567891S", "PT0.999999999S", "-PT0.999999999S", "P106751991167D", "P106751991167300D",
        "P106751991167300DT", "PT2562047788015H", "PT2562047788016H", "PT9223372036854775.807S",
        "PT9223372036854775.808S", "-PT9223372036854775.808S", "PT-9223372036854775.808S", "PT9223372036854775807S",
        "PT9223372036854775808S", "PT-9223372036854775808S", "-PT-9223372036854775808S", "PT153722867280912930M",
        "PT153722867280912931M", "P1D1D", "P+1D", "P--1D", "PT1M-30S", "P0DT0H0M0.000000000S", "PT00000000001S",
    };

    static void durations() {
        Jsonl out = golden("scan_durations.jsonl");
        for (int i = 0; i < DURATIONS.length; i++) {
            String text = DURATIONS[i];
            Long millis;
            try {
                millis = Duration.parse(text).toMillis();
            } catch (RuntimeException refused) {
                millis = null;
            }
            out.add("duration-%02d".formatted(i), "text", text, "millis", millis);
        }
        out.close();
    }

    // ---- Double.toString(Double.parseDouble(literal)): how a JsonNode holding a double prints it.
    static final String[] DOUBLES = {
        "0.1", "1.5", "2.50", "1e2", "1E7", "1e-4", "0.001", "0.0001", "1234567.0", "9999999.0", "10000000.0",
        "123456789.0", "-0.0", "0.0", "1e-3", "9.999e-4", "1e23", "9.999999999999999e22", "1.7976931348623157e308",
        "2.2250738585072014e-308", "4.35", "100.0", "-12.345", "3.141592653589793", "1e21", "123456.789e3",
        "0.30000000000000004", "1e0", "6.02214076e23", "1.0E-5", "12345678901234567890123.0",
    };

    static void doubles() {
        Jsonl out = golden("sbom_numbers.jsonl");
        for (int i = 0; i < DOUBLES.length; i++) {
            String literal = DOUBLES[i];
            out.add("number-%02d".formatted(i), "literal", literal, "javaString", Double.toString(Double.parseDouble(literal)));
        }
        out.close();
    }

    // ---- DetectedLanguages.write over Language.fromWireName.
    static final List<String> WIRE_NAMES = List.of("apex", "bash", "c", "clojure", "csharp", "dockerfile", "elixir",
            "go", "html", "java", "javascript", "json", "kotlin", "ocaml", "php", "python", "ruby", "rust", "scala",
            "solidity", "swift", "terraform", "typescript", "yaml");

    static Optional<String> fromWireName(String value) {
        if (value == null) return Optional.empty();
        String normalized = value.trim().toLowerCase(Locale.ROOT);
        return WIRE_NAMES.stream().filter(normalized::equals).findFirst();
    }

    static String detectedLanguages(Collection<String> names) {
        return names.stream().map(Artifacts::fromWireName).flatMap(Optional::stream).distinct().sorted()
                .collect(Collectors.joining(","));
    }

    static final String[][] LANGUAGE_SETS = {
        {}, {"java"}, {"typescript", " Java ", "zig", "java"}, {"JAVA", "Go", "\tgo\n", " go"},
        {"Kotlin", "KOTLIN"}, {"TYPESCRİPT", "İ"}, {"yaml", "YAML", "Yaml", "yml"},
        {"c", "C", "c++", "csharp", "c#"}, {"\u0000rust\u001f", "rust\u0085", " rust"}, {"ﬀ", "html"},
    };

    static void languages() {
        Jsonl out = golden("detected_languages.jsonl");
        for (int i = 0; i < LANGUAGE_SETS.length; i++) {
            String[] names = LANGUAGE_SETS[i];
            out.add("languages-%d".formatted(i), "names", names, "written", detectedLanguages(Arrays.asList(names)));
        }
        out.close();
    }

    // ---- ExaminedTypes.write: every subset of the built-in types the ingestor declares.
    static final List<String> BUILT_IN = List.of("vulnerability", "secret", "iac", "sast", "quality", "eol", "license");

    static void examinedTypes() {
        Jsonl out = golden("examined_types.jsonl");
        int[][] subsets = {{}, {0}, {1, 2, 0}, {3, 4}, {0, 1, 2, 3, 4}, {6, 5, 4, 3, 2, 1, 0}};
        for (int i = 0; i < subsets.length; i++) {
            List<String> names = Arrays.stream(subsets[i]).mapToObj(BUILT_IN::get).toList();
            String written = names.stream().sorted().collect(Collectors.joining(","));
            out.add("examined-%d".formatted(i), "types", names, "written", written);
        }
        out.close();
    }

    // ---- ScanDispatcher.failureSummary.
    record Failure(String step, String reason) {}

    static String failureSummary(List<Failure> failures) {
        if (failures.isEmpty()) return null;
        String joined = failures.stream().map(failure -> failure.step() + ": " + failure.reason())
                .reduce((left, right) -> left + " | " + right).orElse("");
        return joined.length() <= 2_000 ? joined : joined.substring(0, 2_000);
    }

    // A failure is written as its step, a piece of its reason and how many times the piece is repeated; the column
    // as its length in UTF-16 units, its last twelve characters, and whether `substring` cut a surrogate pair in
    // half — the half is left out of the characters, since no Rust string holds one.
    record Case(String step, String piece, int repeat) {
        Failure failure() {
            return new Failure(step, piece == null ? null : piece.repeat(repeat));
        }
    }

    static void failureSummaries() {
        Jsonl out = golden("failure_summaries.jsonl");
        List<List<Case>> cases = List.of(
                List.of(),
                List.of(new Case("secrets", "gitleaks exited 2", 1)),
                List.of(new Case(null, null, 0), new Case("sast", null, 0), new Case(null, "r", 1)),
                List.of(new Case("\u00e9", "\u4e2d\u6587 \u0000 | x", 1), new Case("", "", 1)),
                // "ab: " and 998 emoji: exactly 2 000 units, nothing cut.
                List.of(new Case("ab", "\uD83D\uDE00", 998)),
                // "a: " and 999 emoji: 2 001 units, and the cut falls inside the last pair.
                List.of(new Case("a", "\uD83D\uDE00", 999)),
                List.of(new Case("a", "\uD83D\uDE00", 999), new Case("b", "c", 1)),
                List.of(new Case("x", "y", 1_995), new Case("step", "reason", 1)),
                List.of(new Case("s", "\u00e9", 2_000)));
        for (int i = 0; i < cases.size(); i++) {
            List<Case> failures = cases.get(i);
            List<Object> list = failures.stream()
                    .map(c -> (Object) Jsonl.obj("step", c.step(), "piece", c.piece(), "repeat", c.repeat()))
                    .toList();
            String column = failureSummary(failures.stream().map(Case::failure).toList());
            Map<String, Object> shown = null;
            if (column != null) {
                boolean half = Character.isHighSurrogate(column.charAt(column.length() - 1));
                String whole = half ? column.substring(0, column.length() - 1) : column;
                int from = whole.offsetByCodePoints(whole.length(), -Math.min(12, whole.codePointCount(0, whole.length())));
                shown = Jsonl.obj("utf16Length", column.length(), "end", whole.substring(from), "halfPair", half);
            }
            out.add("failures-%d".formatted(i), "failures", list, "column", shown);
        }
        out.close();
    }

    // ---- ScanIngestor.downgradeLowConfidence, for every severity and the confidences a rule may declare.
    enum Severity { CRITICAL, HIGH, MEDIUM, LOW, NEGLIGIBLE, UNKNOWN }

    static Severity downgradeLowConfidence(Severity severity, String confidence) {
        if (!"LOW".equals(confidence)) {
            return severity;
        }
        return switch (severity) {
            case CRITICAL -> Severity.HIGH;
            case HIGH -> Severity.MEDIUM;
            case MEDIUM, LOW -> Severity.LOW;
            case NEGLIGIBLE, UNKNOWN -> severity;
        };
    }

    static void downgrades() {
        Jsonl out = golden("downgrades.jsonl");
        String[] confidences = {"LOW", "low", "MEDIUM", "HIGH", " LOW", null};
        for (Severity severity : Severity.values()) {
            for (int i = 0; i < confidences.length; i++) {
                String confidence = confidences[i];
                String name = severity.name().toLowerCase(Locale.ROOT);
                out.add(name + "/confidence-" + i, "severity", name, "confidence", confidence,
                        "downgraded", downgradeLowConfidence(severity, confidence).name().toLowerCase(Locale.ROOT));
            }
        }
        out.close();
    }
}
