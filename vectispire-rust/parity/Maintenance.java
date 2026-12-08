// Golden vectors for the gate's coverage rule and the hourly housekeeping: the ecosystems a verdict names and
// its sentence, the SLA breach's message and the instant it is stamped with, the scan payloads the retention
// rule drops, and the evidence window's cutoff. JDK only — no classpath.
//
// The logic is copied from vectispire-common's RuleCoverage (assess, languageOf, ecosystemOf, ruleTreePath),
// BundledRules.expected(), PolicyGate's coverage violation, RetentionPolicy.prunable and
// EvidenceRetention.cutoff, and from vectispire-core's IssueSignals.slaBreach (the message) and
// SlaBreachSignals (the due instant: first seen plus the window), as written.
//
// What it proves: Java's string rules on rule paths (String.isBlank, toLowerCase(Locale.ROOT), the
// backslash), Instant.toString's fraction width, Duration.toDays, and the retention rank — values the JVM
// computed, never the Rust formula re-written.
//
// **The order of two uncovered ecosystems is salted.** RuleCoverage answers Set.copyOf of a TreeSet, and the
// gate takes List.copyOf of that: its iteration order changes from one JVM start to the next. Each case
// therefore prints the set's members sorted and, apart, the sentence as this run wrote it; the Rust test
// compares the sorted members and holds its own sentence to one of the orders the JVM can write.
//
// Prints Rust tuples. Regenerate: java -Duser.language=en -Duser.country=US vectispire-rust/parity/Maintenance.java
import java.time.Duration;
import java.time.Instant;
import java.util.*;

public class Maintenance {

    // ------------------------------------------------------------------ RuleCoverage

    static final List<String> BUNDLED = List.of("gitleaks/gitleaks.toml", "semgrep/python/dangerous-eval.yaml");
    static final String BUNDLED_LANGUAGE = "python";
    static final Map<String, String> ECOSYSTEM_LANGUAGE = ecosystems();

    static Map<String, String> ecosystems() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put("maven", "java");
        map.put("gradle", "java");
        map.put("npm", "javascript");
        map.put("pypi", "python");
        map.put("golang", "go");
        map.put("go", "go");
        map.put("cargo", "rust");
        map.put("nuget", "csharp");
        map.put("composer", "php");
        map.put("gem", "ruby");
        return Map.copyOf(map);
    }

    record StoredFile(String path, String originalName) {}

    static String ruleTreePath(StoredFile file) {
        String origin = file.originalName() == null ? "" : file.originalName().replace('\\', '/');
        return origin.contains("/") ? "semgrep/" + origin : file.path();
    }

    static Optional<String> languageOf(String path) {
        if (path == null) {
            return Optional.empty();
        }
        List<String> segments = new ArrayList<>(List.of(path.replace('\\', '/').split("/")));
        segments.removeIf(String::isBlank);
        if (segments.size() < 3 || !"semgrep".equalsIgnoreCase(segments.getFirst())) {
            return Optional.empty();
        }
        return Optional.of(segments.get(1).toLowerCase(Locale.ROOT));
    }

    static Optional<String> ecosystemOf(String purl) {
        if (purl == null || !purl.startsWith("pkg:")) {
            return Optional.empty();
        }
        String rest = purl.substring("pkg:".length());
        int slash = rest.indexOf('/');
        if (slash <= 0) {
            return Optional.empty();
        }
        return Optional.of(rest.substring(0, slash).toLowerCase(Locale.ROOT));
    }

    /** RuleCoverage.assess(...).uncovered(), as RuleCoverageService.uncoveredEcosystemsOf copies it. */
    static List<String> uncoveredOf(List<StoredFile> active, List<String> purls) {
        if (purls.isEmpty()) {
            return List.of();
        }
        List<String> paths = new ArrayList<>(BUNDLED);
        active.stream().map(Maintenance::ruleTreePath).forEach(paths::add);
        Set<String> languages = new TreeSet<>();
        for (String path : paths) {
            languageOf(path).ifPresent(languages::add);
        }
        Set<String> ecosystems = new TreeSet<>();
        for (String purl : purls) {
            ecosystemOf(purl).ifPresent(ecosystems::add);
        }
        Set<String> uncovered = new TreeSet<>();
        for (String ecosystem : ecosystems) {
            String language = ECOSYSTEM_LANGUAGE.get(ecosystem);
            if (language != null && !languages.contains(language)) {
                uncovered.add(ecosystem);
            }
        }
        boolean onlyBundled = languages.isEmpty() || languages.equals(Set.of(BUNDLED_LANGUAGE));
        boolean partial = !onlyBundled && !uncovered.isEmpty();
        return List.copyOf(partial ? Set.copyOf(uncovered) : Set.<String>of());
    }

    /** PolicyGate's coverage violation, for a policy with fail_on_uncovered_languages. */
    static String reason(List<String> uncovered) {
        return uncovered.isEmpty()
                ? null
                : "no installed rule covers " + String.join(", ", uncovered) + " — this target's code was not examined";
    }

    // ------------------------------------------------------------------ IssueSignals.slaBreach

    static String slaMessage(String severityName, long issueId, String identifier, long windowDays, Instant firstSeen) {
        Duration window = Duration.ofDays(windowDays);
        return severityName + " issue " + issueId + " (" + identifier + ") passed its " + window.toDays()
                + "-day remediation deadline, open since " + firstSeen;
    }

    // ------------------------------------------------------------------ RetentionPolicy

    record Candidate(long scanId, String target, Instant createdAt) {}

    static List<Long> prunable(int keepPerTarget, long maxAgeDays, List<Candidate> candidates, Instant now) {
        Duration maxAge = Duration.ofDays(maxAgeDays);
        if (keepPerTarget == 0 && maxAge.isZero()) {
            return List.of();
        }
        Optional<Instant> cutoff = maxAge.isZero() ? Optional.empty() : Optional.of(now.minus(maxAge));
        Map<String, Integer> rankPerTarget = new HashMap<>();
        List<Long> purgeable = new ArrayList<>();
        for (Candidate candidate : candidates) {
            int rank = rankPerTarget.merge(candidate.target(), 1, Integer::sum) - 1;
            boolean withinKeepWindow = keepPerTarget != 0 && rank < keepPerTarget;
            boolean recentEnough = cutoff.map(candidate.createdAt()::isAfter).orElse(false);
            if (withinKeepWindow || recentEnough) {
                continue;
            }
            purgeable.add(candidate.scanId());
        }
        return purgeable;
    }

    static Optional<Instant> evidenceCutoff(int days, Instant now) {
        return days <= 0 ? Optional.empty() : Optional.of(now.minus(Duration.ofDays(days)));
    }

    // ------------------------------------------------------------------ output

    static String str(String s) {
        if (s == null) {
            return "None";
        }
        StringBuilder out = new StringBuilder("Some(\"");
        s.codePoints().forEach(c -> {
            if (c == '"' || c == '\\') {
                out.append('\\').appendCodePoint(c);
            } else if (c < 0x20 || c > 0x7e) {
                out.append(String.format("\\u{%x}", c));
            } else {
                out.appendCodePoint(c);
            }
        });
        return out.append("\")").toString();
    }

    static String list(Collection<String> values) {
        StringBuilder out = new StringBuilder("&[");
        for (String v : values) {
            out.append(str(v).substring(5, str(v).length() - 1)).append(", ");
        }
        return out.append("]").toString();
    }

    static String files(List<StoredFile> files) {
        StringBuilder out = new StringBuilder("&[");
        for (StoredFile f : files) {
            out.append("(").append(str(f.path()).substring(5, str(f.path()).length() - 1)).append(", ")
                    .append(str(f.originalName())).append("), ");
        }
        return out.append("]").toString();
    }

    public static void main(String[] args) {
        StoredFile java = new StoredFile("rule-0001.yaml", "java/sqli.yaml");
        StoredFile go = new StoredFile("rule-0002.yaml", "Go\\net\\ssrf.yaml");
        StoredFile flat = new StoredFile("rule-0003.yaml", "flat.yaml");
        StoredFile nbsp = new StoredFile("rule-0004.yaml", " /x.yaml");
        StoredFile emSpace = new StoredFile("rule-0005.yaml", "JAVASCRIPT/ /xss.yaml");
        StoredFile shallow = new StoredFile("rule-0006.yaml", "ruby/x.yaml");
        StoredFile blankFirst = new StoredFile("rule-0007.yaml", " /php/x.yaml");

        record Case(String name, List<StoredFile> active, List<String> purls) {}
        List<Case> cases = List.of(
                new Case("bundled_only", List.of(), List.of("pkg:npm/", "pkg:maven/")),
                new Case("no_inventory", List.of(java), List.of()),
                new Case("one_gap", List.of(java), List.of("pkg:maven/", "pkg:npm/", "pkg:deb/", "")),
                new Case("covered", List.of(java), List.of("pkg:gradle/", "pkg:deb/")),
                new Case("upper_case_type", List.of(java), List.of("pkg:NPM/")),
                new Case("backslashes_and_case", List.of(go), List.of("pkg:golang/", "pkg:go/", "pkg:maven/")),
                new Case("flat_name_is_no_language", List.of(flat), List.of("pkg:npm/")),
                new Case("nbsp_is_a_language", List.of(nbsp), List.of("pkg:npm/")),
                new Case("em_space_segment_dropped", List.of(emSpace), List.of("pkg:npm/", "pkg:pypi/")),
                new Case("two_segments_read_as_a_language", List.of(shallow), List.of("pkg:gem/", "pkg:cargo/")),
                new Case("blank_first_segment", List.of(blankFirst), List.of("pkg:composer/", "pkg:nuget/")),
                new Case("slash_first", List.of(java), List.of("pkg:/npm", "pkg:npm", "npm/")),
                new Case("many", List.of(java), List.of("pkg:npm/", "pkg:pypi/", "pkg:golang/", "pkg:cargo/", "pkg:nuget/",
                        "pkg:composer/", "pkg:gem/")));

        System.out.println("// (case, active files (path, original name), package types, uncovered sorted, reason as this JVM run wrote it)");
        for (Case c : cases) {
            List<String> uncovered = uncoveredOf(c.active(), c.purls());
            System.out.println("(\"" + c.name() + "\", " + files(c.active()) + ", " + list(c.purls()) + ", "
                    + list(new TreeSet<>(uncovered)) + ", " + str(reason(uncovered)) + "),");
        }

        System.out.println();
        System.out.println("// (severity name, issue, identifier, window days, first seen, due at, message)");
        Object[][] breaches = {
                {"CRITICAL", 7L, "CVE-2026-1", 15L, "2026-09-19T10:00:00Z"},
                {"HIGH", 12L, "GHSA-xxxx", 30L, "2026-08-01T00:00:00.120Z"},
                {"MEDIUM", 3L, "aws-key", 90L, "2026-05-02T03:04:05.000006Z"},
                {"LOW", 99L, "null", 180L, "2026-01-31T23:59:59.999999999Z"},
        };
        for (Object[] b : breaches) {
            Instant first = Instant.parse((String) b[4]);
            Instant due = first.plus(Duration.ofDays((Long) b[3]));
            System.out.println("(\"" + b[0] + "\", " + b[1] + ", \"" + b[2] + "\", " + b[3] + ", \"" + first + "\", \""
                    + due + "\", " + str(slaMessage((String) b[0], (Long) b[1], (String) b[2], (Long) b[3], first)) + "),");
        }

        System.out.println();
        Instant now = Instant.parse("2026-12-08T12:00:00Z");
        List<Candidate> candidates = new ArrayList<>();
        // Newest first, target by target interleaved as the query's `order by created_at desc, id desc` gives them.
        long id = 100;
        for (int day = 0; day < 130; day += 10) {
            Instant at = now.minus(Duration.ofDays(day));
            candidates.add(new Candidate(id--, "repository:1", at));
            if (day % 20 == 0) {
                candidates.add(new Candidate(id--, "container:1", at));
            }
        }
        candidates.add(new Candidate(1, "repository:2", now.minus(Duration.ofDays(400))));
        System.out.println("// candidates (id, target, created at), newest first");
        for (Candidate c : candidates) {
            System.out.println("(" + c.scanId() + ", \"" + c.target() + "\", \"" + c.createdAt() + "\"),");
        }
        System.out.println("// (keep per target, max age days, prunable ids)");
        int[][] policies = {{10, 90}, {0, 90}, {3, 0}, {0, 0}, {2, 30}, {100, 1}};
        for (int[] p : policies) {
            System.out.println("(" + p[0] + ", " + p[1] + ", &" + prunable(p[0], p[1], candidates, now) + "),");
        }

        System.out.println();
        System.out.println("// (evidence_retention_days, cutoff)");
        for (int days : new int[] {400, 1, 0, -5}) {
            System.out.println("(" + days + ", " + str(evidenceCutoff(days, now).map(Instant::toString).orElse(null)) + "),");
        }
    }
}
