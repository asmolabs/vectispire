// Golden values for a project's and a solution's scorecard — the `scorecard` member of
// GET /api/v1/projects/{id}/compliance and GET /api/v1/solutions/{id}/compliance, CI/CD contracts.
//
// `CandidateScore`, `SecurityGrade` and `SecurityScorecard` are vectispire-common's, and `Terms`, `Coverage`,
// `card`, `cappedToCoverage`, `weaker` and the body of `getScopeScorecard` are vectispire-core's
// `SecurityScorecardService`, **copied verbatim** (the reads replaced by the case's own rows: each target's
// grading rows, its disallowed licences, whether it holds a completed scan; InvalidInputException is
// IllegalArgumentException). JDK only, no classpath.
//
// Writes vectispire-domain/tests/golden/scorecards.jsonl (parity/Jsonl.java), read by java_parity_scorecards.rs:
// one scope per line — its id, its targets and their grading rows — and `card`, the scorecard as Jackson writes it
// (records' components in declaration order, enums by name, a double by Double.toString), embedded unchanged.
// Regenerate: java vectispire-rust/parity/Scorecards.java
import java.util.*;

public class Scorecards {

    record Row(String severity, boolean kev, String state, long count) {}

    record Target(boolean container, long id, long licences, boolean observed, List<Row> rows) {
        String key() { return (container ? "container:" : "repository:") + id; }
    }

    record Case(String kind, long id, String name, long overdue, List<Target> targets) {}

    public static void main(String[] args) throws Exception {
        Random random = new Random(20261207L);
        List<Map.Entry<String, Case>> cases = new ArrayList<>(fixed());
        for (int i = 0; i < 400; i++) {
            cases.add(Map.entry("seeded-%03d".formatted(i), random(random, i)));
        }
        Jsonl out = new Jsonl("vectispire-domain", "scorecards.jsonl");
        for (Map.Entry<String, Case> named : cases) {
            Case c = named.getValue();
            List<Object> targets = new ArrayList<>();
            for (Target t : c.targets()) {
                List<Object> rows = new ArrayList<>();
                for (Row r : t.rows()) {
                    rows.add(Jsonl.obj("severity", r.severity(), "kev", r.kev(), "state", r.state(), "count", r.count()));
                }
                targets.add(Jsonl.obj("kind", t.container() ? "container" : "repository", "id", t.id(),
                        "disallowedLicences", t.licences(), "completedScan", t.observed(), "rows", rows));
            }
            out.add(named.getKey(), "scope", Jsonl.obj("kind", c.kind(), "id", c.id(), "name", c.name()),
                    "overdue", c.overdue(), "targets", targets, "card", Jsonl.raw(json(scopeCard(c))));
        }
        out.close();
    }

    static List<Map.Entry<String, Case>> fixed() {
        List<Map.Entry<String, Case>> cases = new ArrayList<>();
        // Nothing filed, nothing observed.
        cases.add(Map.entry("nothing-filed", new Case("project", 1, "Empty", 0, List.of())));
        // One target never scanned holding issues: NO_DATA, the counts kept.
        cases.add(Map.entry("never-scanned-holding-issues", new Case("project", 2, "Never", 3, List.of(
                new Target(false, 1, 2, false, List.of(new Row("critical", true, "open", 2)))))));
        // Clean and observed: 100, A+.
        cases.add(Map.entry("clean-and-observed", new Case("solution", 3, "Clean", 0, List.of(new Target(false, 1, 0, true, List.of())))));
        // Two observed at one score: the more risk points is the weaker.
        cases.add(Map.entry("tie-at-one-score-more-risk-is-weaker", new Case("solution", 4, "Ties", 0, List.of(
                new Target(false, 1, 0, true, List.of(new Row("critical", true, "open", 1))),
                new Target(false, 2, 0, true, List.of(new Row("critical", true, "open", 1), new Row("low", false, "open", 1)))))));
        // One observed of three: capped at 33.
        cases.add(Map.entry("capped-at-the-observed-share", new Case("project", 5, "Capped", 1, List.of(
                new Target(false, 1, 0, true, List.of()),
                new Target(true, 1, 1, false, List.of(new Row("high", false, "open", 1))),
                new Target(true, 2, 0, false, List.of())))));
        // Closed and resolved rows, a null state and a null severity, an odd case.
        cases.add(Map.entry("closed-resolved-null-state-null-severity-any-case", new Case("project", 6, "États — «ñ»", 0, List.of(
                new Target(false, 7, 0, true, List.of(
                        new Row("CRITICAL", false, "CLOSED", 5),
                        new Row("High", false, null, 2),
                        new Row(null, false, "open", 3),
                        new Row("negligible", false, "Resolved", 4),
                        new Row("unknown", true, "open", 1)))))));
        return cases;
    }

    static final String[] SEVERITIES = {"critical", "high", "medium", "low", "negligible", "unknown", "CRITICAL", null};
    static final String[] STATES = {"open", "open", "open", "resolved", "closed", null, "OPEN"};

    static Case random(Random random, int index) {
        int n = random.nextInt(5);
        List<Target> targets = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (int t = 0; t < n; t++) {
            boolean container = random.nextInt(3) == 0;
            long id = 1 + random.nextInt(6);
            Target candidate;
            List<Row> rows = new ArrayList<>();
            int m = random.nextInt(4);
            for (int r = 0; r < m; r++) {
                rows.add(new Row(SEVERITIES[random.nextInt(SEVERITIES.length)], random.nextInt(5) == 0,
                        STATES[random.nextInt(STATES.length)], 1 + random.nextInt(random.nextBoolean() ? 3 : 60)));
            }
            candidate = new Target(container, id, random.nextInt(4) == 0 ? random.nextInt(5) : 0,
                    random.nextInt(4) != 0, rows);
            if (seen.add(candidate.key())) {
                targets.add(candidate);
            }
        }
        // The scope lists its targets repositories then images, each ascending — as the tree hands them.
        targets.sort(Comparator.comparing(Target::container).thenComparingLong(Target::id));
        return new Case(random.nextBoolean() ? "project" : "solution", 10 + index, "Scope " + index,
                random.nextInt(3) == 0 ? random.nextInt(40) : 0, targets);
    }

    static String opt(String s) { return s == null ? "None" : "Some(" + q(s) + ")"; }

    static String q(String s) {
        StringBuilder b = new StringBuilder("\"");
        s.codePoints().forEach(cp -> {
            if (cp == '"' || cp == '\\') b.append('\\').appendCodePoint(cp);
            else if (cp >= 0x20 && cp < 0x7f) b.appendCodePoint(cp);
            else b.append(String.format("\\u{%x}", cp));
        });
        return b.append('"').toString();
    }

    // ---- getScopeScorecard over the case's rows

    static SecurityScorecard scopeCard(Case c) {
        List<Row> all = new ArrayList<>();
        Map<String, Terms> byTarget = new LinkedHashMap<>();
        Set<String> observed = new HashSet<>();
        for (Target t : c.targets()) {
            all.addAll(t.rows());
            List<Row> open = t.rows().stream().filter(r -> Terms.isOpen(r.state())).toList();
            if (!open.isEmpty()) {
                byTarget.put(t.key(), Terms.of(open));
            }
            if (t.observed()) {
                observed.add(t.key());
            }
        }
        Target weakest = null;
        CandidateScore.Result weakestResult = null;
        long licences = 0;
        for (Target target : c.targets()) {
            long refused = target.licences();
            licences += refused;
            if (!observed.contains(target.key())) {
                continue;
            }
            CandidateScore.Result result =
                    CandidateScore.of(byTarget.getOrDefault(target.key(), Terms.NONE).weighed(refused), WEIGHTS);
            if (weakestResult == null || weaker(result, weakestResult)) {
                weakest = target;
                weakestResult = result;
            }
        }
        SecurityScorecard.WeakestTarget named = weakest == null
                ? null
                : new SecurityScorecard.WeakestTarget(weakest.container() ? "container" : "repository", weakest.id(),
                        (weakest.container() ? "image-" : "repo-") + weakest.id(), weakestResult.score(),
                        SecurityGrade.fromScore(weakestResult.score()), weakestResult.riskPoints());
        return card(c.id(), c.kind(), c.name(), Terms.of(all), licences,
                !observed.isEmpty(), c.overdue(), new Coverage(c.targets().size(), observed.size()),
                named == null ? null : named.score(), named);
    }

    static final CandidateScore.Weights WEIGHTS = CandidateScore.Weights.PROPOSED;

    private static boolean weaker(CandidateScore.Result candidate, CandidateScore.Result current) {
        return candidate.score() < current.score()
                || (candidate.score() == current.score() && candidate.riskPoints() > current.riskPoints());
    }

    private record Terms(
            long critical, long high, long medium, long low, long kev,
            long exploitedWeighed, long criticalWeighed, long highWeighed, long mediumWeighed, long lowWeighed) {

        static final Terms NONE = new Terms(0, 0, 0, 0, 0, 0, 0, 0, 0, 0);

        static boolean isOpen(String state) {
            return !"closed".equalsIgnoreCase(state) && !"resolved".equalsIgnoreCase(state);
        }

        static Terms of(List<Row> rows) {
            long[] shown = new long[5];
            long[] weighed = new long[5];
            for (Row row : rows) {
                if (!isOpen(row.state())) {
                    continue;
                }
                String severity = row.severity() == null ? null : row.severity().toUpperCase(Locale.ROOT);
                int slot;
                if ("CRITICAL".equals(severity)) {
                    slot = 0;
                } else if ("HIGH".equals(severity)) {
                    slot = 1;
                } else if (severity == null || "MEDIUM".equals(severity)) {
                    slot = 2;
                } else {
                    slot = 3;
                }
                shown[slot] += row.count();
                if (row.kev()) {
                    shown[4] += row.count();
                    weighed[4] += row.count();
                } else {
                    weighed[slot] += row.count();
                }
            }
            return new Terms(shown[0], shown[1], shown[2], shown[3], shown[4],
                    weighed[4], weighed[0], weighed[1], weighed[2], weighed[3]);
        }

        CandidateScore.Counts weighed(long licences) {
            return new CandidateScore.Counts(
                    exploitedWeighed, criticalWeighed, highWeighed, mediumWeighed, lowWeighed, licences);
        }
    }

    private record Coverage(int total, int observed) {}

    private static int cappedToCoverage(int score, Coverage coverage) {
        int never = coverage.total() - coverage.observed();
        return never > 0
                ? Math.min(score, Math.round(((float) coverage.observed() / coverage.total()) * 100))
                : score;
    }

    private static SecurityScorecard card(
            Long targetId,
            String targetKind,
            String targetName,
            Terms open,
            long licenseViolations,
            boolean hasAttestation,
            long overdueCount,
            Coverage coverage,
            Integer uncapped,
            SecurityScorecard.WeakestTarget weakest) {

        List<String> recommendations = new ArrayList<>();

        long criticalCount = open.critical();
        long highCount = open.high();
        long kevCount = open.kev();

        if (licenseViolations > 0) {
            recommendations.add("Remediate " + licenseViolations + " disallowed open source license violation(s).");
        }
        if (!hasAttestation) {
            recommendations.add("Complete a scan: no in-toto attestation can be issued for a target never scanned.");
        }
        if (kevCount > 0) {
            recommendations.add("Urgent: Eliminate " + kevCount + " actively exploited CISA KEV vulnerability(ies).");
        }
        if (criticalCount > 0) {
            recommendations.add("Prioritize resolution of " + criticalCount + " critical severity issue(s).");
        }
        if (highCount > 0) {
            recommendations.add("Schedule remediation of " + highCount + " high severity issue(s).");
        }
        if (overdueCount > 0) {
            recommendations.add("Resolve " + overdueCount + " issue(s) past their remediation deadline.");
        }
        int never = coverage.total() - coverage.observed();
        if (coverage.observed() > 0 && never > 0) {
            recommendations.add(0, "Scan the " + never + " target(s) never scanned: the score covers "
                    + coverage.observed() + "/" + coverage.total() + " target(s), and is capped at that share.");
        }
        if (recommendations.isEmpty()) {
            recommendations.add("Maintain current posture with continuous automated scanning.");
        }

        boolean noData = coverage.observed() == 0 || uncapped == null;
        Integer score = noData ? null : cappedToCoverage(uncapped, coverage);
        SecurityGrade grade = noData ? SecurityGrade.NO_DATA : SecurityGrade.fromScore(score);

        return new SecurityScorecard(
                targetId,
                targetKind,
                targetName,
                score,
                grade,
                noData ? null : CandidateScore.riskPoints(open.weighed(licenseViolations), WEIGHTS),
                coverage.total(),
                coverage.observed(),
                criticalCount,
                highCount,
                kevCount,
                overdueCount,
                licenseViolations,
                hasAttestation,
                noData ? null : weakest,
                recommendations);
    }

    // ---- vectispire-common, verbatim

    enum SecurityGrade {
        A_PLUS, A, B, C, D, F, NO_DATA;

        static SecurityGrade fromScore(int score) {
            if (score >= 95) return A_PLUS;
            if (score >= 85) return A;
            if (score >= 70) return B;
            if (score >= 55) return C;
            if (score >= 40) return D;
            return F;
        }
    }

    record SecurityScorecard(
            Long targetId,
            String targetKind,
            String targetName,
            Integer score,
            SecurityGrade grade,
            Double riskPoints,
            int totalTargets,
            int observedTargets,
            long openCriticalCount,
            long openHighCount,
            long openKevCount,
            long overdueCount,
            long licenseViolationCount,
            boolean hasAttestation,
            WeakestTarget weakestTarget,
            List<String> recommendations) {

        record WeakestTarget(
                String targetKind, long targetId, String targetName, int score, SecurityGrade grade, double riskPoints) {}
    }

    static final class CandidateScore {
        static final int EXPLOITED_CAP = 54;
        private static final double MAX_PARAMETER = 1_000_000;

        record Weights(
                double exploited, double critical, double high, double medium, double low, double licence, double k) {
            static final Weights PROPOSED = new Weights(25, 10, 4, 0.5, 0.125, 4, 55);
        }

        record Counts(long exploited, long critical, long high, long medium, long low, long licences) {}

        record Result(int score, SecurityGrade grade, double riskPoints) {}

        static double riskPoints(Counts counts, Weights weights) {
            return counts.exploited() * weights.exploited()
                    + counts.critical() * weights.critical()
                    + counts.high() * weights.high()
                    + counts.medium() * weights.medium()
                    + counts.low() * weights.low()
                    + counts.licences() * weights.licence();
        }

        static double exact(Counts counts, Weights weights) {
            return 100 * Math.exp(-riskPoints(counts, weights) / weights.k());
        }

        static Result of(Counts counts, Weights weights) {
            int score = (int) Math.max(1, Math.round(exact(counts, weights)));
            if (counts.exploited() > 0) {
                score = Math.min(score, EXPLOITED_CAP);
            }
            return new Result(score, SecurityGrade.fromScore(score), riskPoints(counts, weights));
        }
    }

    // ---- JSON as Jackson writes these records

    static String str(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20) b.append(String.format("\\u%04X", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }

    static String json(SecurityScorecard s) {
        StringBuilder b = new StringBuilder("{");
        b.append("\"targetId\":").append(s.targetId())
                .append(",\"targetKind\":").append(str(s.targetKind()))
                .append(",\"targetName\":").append(str(s.targetName()))
                .append(",\"score\":").append(s.score())
                .append(",\"grade\":").append(str(s.grade().name()))
                .append(",\"riskPoints\":").append(s.riskPoints() == null ? "null" : Double.toString(s.riskPoints()))
                .append(",\"totalTargets\":").append(s.totalTargets())
                .append(",\"observedTargets\":").append(s.observedTargets())
                .append(",\"openCriticalCount\":").append(s.openCriticalCount())
                .append(",\"openHighCount\":").append(s.openHighCount())
                .append(",\"openKevCount\":").append(s.openKevCount())
                .append(",\"overdueCount\":").append(s.overdueCount())
                .append(",\"licenseViolationCount\":").append(s.licenseViolationCount())
                .append(",\"hasAttestation\":").append(s.hasAttestation())
                .append(",\"weakestTarget\":");
        SecurityScorecard.WeakestTarget w = s.weakestTarget();
        if (w == null) {
            b.append("null");
        } else {
            b.append("{\"targetKind\":").append(str(w.targetKind()))
                    .append(",\"targetId\":").append(w.targetId())
                    .append(",\"targetName\":").append(str(w.targetName()))
                    .append(",\"score\":").append(w.score())
                    .append(",\"grade\":").append(str(w.grade().name()))
                    .append(",\"riskPoints\":").append(Double.toString(w.riskPoints()))
                    .append("}");
        }
        b.append(",\"recommendations\":[");
        for (int i = 0; i < s.recommendations().size(); i++) {
            if (i > 0) b.append(',');
            b.append(str(s.recommendations().get(i)));
        }
        return b.append("]}").toString();
    }
}
