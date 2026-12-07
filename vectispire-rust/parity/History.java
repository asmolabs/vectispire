// Golden vectors for the detection-and-triage trail's CSV (`TriageHistoryCsv.render`) and the advisor's
// percentage (`AiVulnerabilityAdvice.percent`): what the JVM writes, byte for byte. JDK only — no classpath.
// The renderer and `SpreadsheetCells.neutralize` are copied from vectispire-common and vectispire-core as they
// stand; the inputs cover a decision and an observation without one, a comment carrying a formula, quotes, a
// comma and a newline, an instant on the second, one with milliseconds and one with microseconds, a component
// with and without its version, absent values, non-ASCII text, a reopening's ended resolution and a request's
// asked-for status.
//
// Prints Rust consts. Regenerate: java vectispire-rust/parity/History.java
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Instant;
import java.util.List;
import java.util.regex.Pattern;

public class History {

    record Repository(String name, String url) {}

    record Decision(String fromStatus, String toStatus, String justification, String comment, String actor,
                    String origin, Instant occurredAt, Instant expiresAt, Instant previousResolvedAt,
                    String requestedStatus) {}

    record Issue(long id, String type, String identifier, String severity, String packageName,
                 String packageVersion, String filePath, String state, String triageStatus, Instant firstSeenAt,
                 Instant resolvedAt, List<Decision> decisions) {}

    record Scan(long id, String status, String branch, String version, String projectType, Instant createdAt,
                List<Issue> issues) {}

    static final List<String> HEADER = List.of(
            "repository", "repository_url", "scan_id", "scan_at", "scan_status", "branch", "project_type", "version",
            "issue_id", "issue_type", "identifier", "severity", "component", "location", "issue_state",
            "current_triage", "first_seen_at", "resolved_at", "decision_at", "decision_from", "decision_to",
            "decision_justification", "decision_actor", "decision_origin", "decision_expires_at", "decision_comment",
            "decision_previous_resolved_at", "decision_requested_status");

    static final Pattern FORMULA_PREFIX = Pattern.compile("^[=+\\-@\\t\\r]");

    static String neutralize(String value) {
        return FORMULA_PREFIX.matcher(value).find() ? "'" + value : value;
    }

    static String render(Repository repository, List<Scan> scans) {
        StringBuilder csv = new StringBuilder();
        csv.append(String.join(",", HEADER)).append('\n');
        for (Scan scan : scans) {
            for (Issue issue : scan.issues()) {
                if (issue.decisions().isEmpty()) {
                    csv.append(line(repository, scan, issue, null)).append('\n');
                    continue;
                }
                for (Decision decision : issue.decisions()) {
                    csv.append(line(repository, scan, issue, decision)).append('\n');
                }
            }
        }
        return csv.toString();
    }

    static String line(Repository repository, Scan scan, Issue issue, Decision decision) {
        return String.join(",",
                quote(repository.name()), quote(repository.url()), quote(String.valueOf(scan.id())),
                quote(stamp(scan.createdAt())), quote(scan.status()), quote(scan.branch()), quote(scan.projectType()),
                quote(scan.version()), quote(String.valueOf(issue.id())), quote(issue.type()),
                quote(issue.identifier()), quote(issue.severity()), quote(component(issue)), quote(issue.filePath()),
                quote(issue.state()), quote(issue.triageStatus()), quote(stamp(issue.firstSeenAt())),
                quote(stamp(issue.resolvedAt())),
                quote(decision == null ? "" : stamp(decision.occurredAt())),
                quote(decision == null ? "" : decision.fromStatus()),
                quote(decision == null ? "" : decision.toStatus()),
                quote(decision == null ? "" : decision.justification()),
                quote(decision == null ? "" : decision.actor()),
                quote(decision == null ? "" : decision.origin()),
                quote(decision == null ? "" : stamp(decision.expiresAt())),
                quote(decision == null ? "" : decision.comment()),
                quote(decision == null ? "" : stamp(decision.previousResolvedAt())),
                quote(decision == null ? "" : decision.requestedStatus()));
    }

    static String component(Issue issue) {
        if (issue.packageName() == null) {
            return "";
        }
        return issue.packageVersion() == null ? issue.packageName() : issue.packageName() + " " + issue.packageVersion();
    }

    static String stamp(Instant instant) {
        return instant == null ? "" : instant.toString();
    }

    static String quote(String value) {
        String safe = value == null ? "" : neutralize(value);
        return '"' + safe.replace("\"", "\"\"") + '"';
    }

    static String percent(double probability) {
        return BigDecimal.valueOf(probability * 100).setScale(3, RoundingMode.HALF_UP).stripTrailingZeros()
                .toPlainString();
    }

    static String rust(String s) {
        StringBuilder out = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20 || c > 0x7e) {
                        out.append(String.format("\\u{%x}", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.append('"').toString();
    }

    public static void main(String[] args) {
        Repository repository = new Repository("Café, \"core\"", "https://***@git.example.com/core.git");
        Decision manual = new Decision("under_review", "not_affected", "component_not_present",
                "=HYPERLINK(\"http://x\")\nline two, with a comma", "alice", "manual",
                Instant.parse("2026-03-07T09:15:00Z"), Instant.parse("2026-09-07T09:15:00.120Z"), null, null);
        Decision request = new Decision("not_affected", "pending_approval", null, "\tasked", "bob", "manual",
                Instant.parse("2026-03-08T10:00:00.123456Z"), null, null, "will_not_fix");
        Decision reopening = new Decision("not_affected", "not_affected", null, null, null, "reopen",
                Instant.parse("2026-04-01T00:00:00Z"), null, Instant.parse("2026-03-20T12:00:00Z"), null);
        Issue triaged = new Issue(41, "vulnerability", "CVE-2026-1", "critical", "log4j-core", "2.14.1", null, "open",
                "pending_approval", Instant.parse("2026-03-03T08:00:00Z"), null, List.of(manual, request, reopening));
        Issue untouched = new Issue(42, "sast", "-rule.id", "low", null, null, "src/a,b.py", "resolved", null,
                Instant.parse("2026-03-03T08:00:00.5Z"), Instant.parse("2026-03-05T08:00:00Z"), List.of());
        Issue nameOnly = new Issue(43, "license", "GPL-3.0", null, "@scope/pkg", null, null, "open", "under_review",
                Instant.parse("2026-03-03T08:00:00Z"), null, List.of());
        Scan newer = new Scan(7, "completed", "main", "2.4.1", "maven", Instant.parse("2026-03-07T09:00:00Z"),
                List.of(triaged, untouched));
        Scan older = new Scan(6, "failed", null, null, null, Instant.parse("2026-03-03T08:00:00.001Z"),
                List.of(nameOnly));
        System.out.println("pub const CSV: &str = " + rust(render(repository, List.of(newer, older))) + ";");
        System.out.println("pub const EMPTY: &str = " + rust(render(repository, List.of())) + ";");
        double[] probabilities = {0.00043, 0.5, 0.123456, 0.0, 1.0, 0.000005, 0.000004, 0.97531, 0.0000149, 0.99995};
        StringBuilder percents = new StringBuilder("pub const PERCENTS: [(f64, &str); " + probabilities.length + "] = [");
        for (double p : probabilities) {
            percents.append("(").append(p).append(", ").append(rust(percent(p))).append("), ");
        }
        System.out.println(percents.append("];"));
    }
}
