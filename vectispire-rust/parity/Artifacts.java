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
// Each section prints Rust tuples to paste into tests/java_parity.rs. Regenerate: java vectispire-rust/parity/Artifacts.java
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

    // Every value is printed as a Rust string literal ("…", non-ASCII escaped as Rust writes it), or None.
    static String q(String s) {
        if (s == null) return "None";
        StringBuilder b = new StringBuilder("\"");
        s.codePoints().forEach(cp -> {
            if (cp == '"' || cp == '\\') b.append('\\').appendCodePoint(cp);
            else if (cp >= 0x20 && cp < 0x7f) b.appendCodePoint(cp);
            else b.append(String.format("\\u{%x}", cp));
        });
        return b.append('"').toString();
    }

    static String some(String s) {
        return s == null ? "None" : "Some(" + q(s) + ")";
    }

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
        System.out.println("// ScanDuration::from_iso8601");
        for (String text : DURATIONS) {
            String millis;
            try {
                millis = "Some(" + Duration.parse(text).toMillis() + ")";
            } catch (RuntimeException refused) {
                millis = "None";
            }
            System.out.println("    (" + q(text) + ", " + millis + "),");
        }
    }

    // ---- Double.toString(Double.parseDouble(literal)): how a JsonNode holding a double prints it.
    static final String[] DOUBLES = {
        "0.1", "1.5", "2.50", "1e2", "1E7", "1e-4", "0.001", "0.0001", "1234567.0", "9999999.0", "10000000.0",
        "123456789.0", "-0.0", "0.0", "1e-3", "9.999e-4", "1e23", "9.999999999999999e22", "1.7976931348623157e308",
        "2.2250738585072014e-308", "4.35", "100.0", "-12.345", "3.141592653589793", "1e21", "123456.789e3",
        "0.30000000000000004", "1e0", "6.02214076e23", "1.0E-5", "12345678901234567890123.0",
    };

    static void doubles() {
        System.out.println("// Sbom::column of a number");
        for (String literal : DOUBLES) {
            System.out.println("    (" + q(literal) + ", " + q(Double.toString(Double.parseDouble(literal))) + "),");
        }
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
        System.out.println("// detected_languages");
        for (String[] names : LANGUAGE_SETS) {
            String list = Arrays.stream(names).map(Artifacts::q).collect(Collectors.joining(", "));
            System.out.println("    (&[" + list + "], " + q(detectedLanguages(Arrays.asList(names))) + "),");
        }
    }

    // ---- ExaminedTypes.write: every subset of the built-in types the ingestor declares.
    static final List<String> BUILT_IN = List.of("vulnerability", "secret", "iac", "sast", "quality", "eol", "license");

    static void examinedTypes() {
        System.out.println("// examined_types");
        int[][] subsets = {{}, {0}, {1, 2, 0}, {3, 4}, {0, 1, 2, 3, 4}, {6, 5, 4, 3, 2, 1, 0}};
        for (int[] subset : subsets) {
            List<String> names = Arrays.stream(subset).mapToObj(BUILT_IN::get).toList();
            String written = names.stream().sorted().collect(Collectors.joining(","));
            System.out.println("    (&[" + names.stream().map(Artifacts::q).collect(Collectors.joining(", ")) + "], "
                    + q(written) + "),");
        }
    }

    // ---- ScanDispatcher.failureSummary.
    record Failure(String step, String reason) {}

    static String failureSummary(List<Failure> failures) {
        if (failures.isEmpty()) return null;
        String joined = failures.stream().map(failure -> failure.step() + ": " + failure.reason())
                .reduce((left, right) -> left + " | " + right).orElse("");
        return joined.length() <= 2_000 ? joined : joined.substring(0, 2_000);
    }

    // A failure is printed as (step, a piece of its reason, how many times the piece is repeated); the column
    // as its length in UTF-16 units, its last twelve characters, and whether `substring` cut a surrogate pair in
    // half — the half is left out of the characters, since no Rust string holds one.
    record Case(String step, String piece, int repeat) {
        Failure failure() {
            return new Failure(step, piece == null ? null : piece.repeat(repeat));
        }
    }

    static void failureSummaries() {
        System.out.println("// failure_summary: (step, piece, repeat) failures, then (UTF-16 length, end, half pair)");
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
        for (List<Case> failures : cases) {
            String list = failures.stream()
                    .map(c -> "(" + some(c.step()) + ", " + some(c.piece()) + ", " + c.repeat() + ")")
                    .collect(Collectors.joining(", "));
            String column = failureSummary(failures.stream().map(Case::failure).toList());
            String shown = "None";
            if (column != null) {
                boolean half = Character.isHighSurrogate(column.charAt(column.length() - 1));
                String whole = half ? column.substring(0, column.length() - 1) : column;
                int from = whole.offsetByCodePoints(whole.length(), -Math.min(12, whole.codePointCount(0, whole.length())));
                shown = "Some((" + column.length() + ", " + q(whole.substring(from)) + ", " + half + "))";
            }
            System.out.println("    (&[" + list + "], " + shown + "),");
        }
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
        System.out.println("// downgrade_low_confidence");
        String[] confidences = {"LOW", "low", "MEDIUM", "HIGH", " LOW", null};
        for (Severity severity : Severity.values()) {
            for (String confidence : confidences) {
                System.out.println("    (" + q(severity.name().toLowerCase(Locale.ROOT)) + ", " + some(confidence) + ", "
                        + q(downgradeLowConfidence(severity, confidence).name().toLowerCase(Locale.ROOT)) + "),");
            }
        }
    }
}
