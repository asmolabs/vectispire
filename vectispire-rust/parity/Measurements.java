// Golden vectors for a checklist line's measurement: vectispire-common's own RuleEvaluation.evaluate applied to
// MeasurementFacts, and the Measurement it returns — outcome, reason, and the evidence as stored
// (Measurement.evidenceJson, whose SHA-256 an answer rests on and a row keeps).
//
// The facts are written once, as JSON, and read here into Java's records (below) and in Rust by serde: both sides
// evaluate the same facts. **Not JDK only** — the classes measured are vectispire-common's, compiled from this commit's
// sources with Jackson and BouncyCastle (see parity/Checklists.java for the classpath), then:
//
//   java -cp /tmp/common:$CP vectispire-rust/parity/Measurements.java
//
// Output: Rust tuples (rule, facts, evidence JSON) to paste into vectispire-domain/tests/java_parity_checklists.rs.
import com.asmolabs.vectispire.common.domain.checklists.*;
import com.asmolabs.vectispire.common.domain.checklists.MeasurementFacts.*;
import com.asmolabs.vectispire.common.domain.plugins.Language;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.DeserializationFeature;
import java.time.Instant;
import java.util.*;

public class Measurements {

    static final ObjectMapper JSON = new ObjectMapper().enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS);
    static final Instant NOW = Instant.parse("2026-10-01T10:00:00Z");

    static String q(String s) {
        StringBuilder out = new StringBuilder("\"");
        s.codePoints().forEach(c -> {
            if (c == '"' || c == '\\') {
                out.append('\\').appendCodePoint(c);
            } else if (c < 0x20 || c > 0x7e) {
                out.append(String.format("\\u{%x}", c));
            } else {
                out.appendCodePoint(c);
            }
        });
        return out.append('"').toString();
    }

    static Optional<String> text(JsonNode node, String key) {
        JsonNode v = node.get(key);
        return v == null || v.isNull() ? Optional.empty() : Optional.of(v.asText());
    }

    static Look look(JsonNode node) {
        return new Look(Source.valueOf(node.get("source").asText().toUpperCase(Locale.ROOT)), node.get("id").asLong(),
                Instant.parse(node.get("at").asText()), text(node, "digest"));
    }

    static Optional<Look> optLook(JsonNode node, String key) {
        JsonNode v = node.get(key);
        return v == null || v.isNull() ? Optional.empty() : Optional.of(look(v));
    }

    static Optional<Set<Language>> languages(JsonNode node, String key) {
        JsonNode v = node.get(key);
        if (v == null || v.isNull()) {
            return Optional.empty();
        }
        Set<Language> set = EnumSet.noneOf(Language.class);
        v.forEach(name -> set.add(Language.fromWireName(name.asText()).orElseThrow()));
        return Optional.of(set);
    }

    static <T> Map<Long, T> byRepository(JsonNode node, java.util.function.Function<JsonNode, T> read) {
        Map<Long, T> map = new HashMap<>();
        if (node != null) {
            node.properties().forEach(e -> map.put(Long.parseLong(e.getKey()), read.apply(e.getValue())));
        }
        return map;
    }

    static ScopeFacts scope(JsonNode n) {
        return switch (n.get("type").asText()) {
            case "scanned" -> new Scanned(optLook(n, "newestProducing"), n.get("sbomStored").asBoolean(),
                    n.get("recordedWithinAge").asInt(), n.get("unrecordedWithinAge").asInt());
            case "pluginRuns" -> {
                List<PluginRun> runs = new ArrayList<>();
                n.get("withinAge").forEach(r -> runs.add(new PluginRun(look(r.get("scan")),
                        PluginState.valueOf(r.get("state").asText()), languages(r, "reads"))));
                yield new PluginRuns(runs, n.get("scansWithinAge").asInt(), n.get("namedBefore").asBoolean());
            }
            case "imported" -> new Imported(optLook(n, "newestProducing"), n.get("unrecordedWithinAge").asBoolean());
            default -> throw new IllegalArgumentException(n.toString());
        };
    }

    static MeasurementFacts facts(JsonNode n) {
        List<Long> repositories = new ArrayList<>();
        n.path("repositoryIds").forEach(id -> repositories.add(id.asLong()));
        Map<String, Map<Long, ScopeFacts>> scopes = new HashMap<>();
        n.path("scopes").properties().forEach(e -> scopes.put(e.getKey(), byRepository(e.getValue(), Measurements::scope)));
        Map<String, Map<Long, List<IssueCount>>> counts = new HashMap<>();
        n.path("counts").properties().forEach(e -> counts.put(e.getKey(), byRepository(e.getValue(), list -> {
            List<IssueCount> rows = new ArrayList<>();
            list.forEach(c -> rows.add(new IssueCount(c.get("severity").asText(), c.get("state").asText(), c.get("count").asLong())));
            return rows;
        })));
        Map<Long, Boolean> scheduled = byRepository(n.get("scheduled"), JsonNode::asBoolean);
        Map<Long, CoverageReport> coverage = byRepository(n.get("coverage"), c -> {
            JsonNode p = c.get("packages");
            Packages packages = switch (p.get("type").asText()) {
                case "notRead" -> new NotRead();
                case "unrecorded" -> new Unrecorded();
                case "notKept" -> new NotKept(p.get("why").asText());
                default -> {
                    List<PackageCounts> kept = new ArrayList<>();
                    p.get("packages").forEach(k -> kept.add(new PackageCounts(k.get("path").asText(),
                            k.get("linesCovered").asLong(), k.get("linesTotal").asLong(),
                            Optional.ofNullable(k.get("branchesCovered")).filter(v -> !v.isNull()).map(JsonNode::asLong),
                            Optional.ofNullable(k.get("branchesTotal")).filter(v -> !v.isNull()).map(JsonNode::asLong))));
                    yield new Kept(kept);
                }
            };
            return new CoverageReport(look(c.get("look")), c.get("linesCovered").asLong(), c.get("linesTotal").asLong(),
                    Optional.ofNullable(c.get("branchesCovered")).filter(v -> !v.isNull()).map(JsonNode::asLong),
                    Optional.ofNullable(c.get("branchesTotal")).filter(v -> !v.isNull()).map(JsonNode::asLong), packages);
        });
        Map<Long, TestReport> tests = byRepository(n.get("tests"), t -> {
            List<Suite> suites = new ArrayList<>();
            t.get("suites").forEach(s -> suites.add(new Suite(s.get("name").asText(), s.get("tests").asInt(),
                    s.get("failures").asInt(), s.get("errors").asInt(), s.get("skipped").asInt())));
            return new TestReport(look(t.get("look")), suites);
        });
        Map<Long, List<Component>> components = byRepository(n.get("components"), list -> {
            List<Component> rows = new ArrayList<>();
            list.forEach(c -> rows.add(new Component(text(c, "name").orElse(null), text(c, "version").orElse(null),
                    text(c, "purl").orElse(null))));
            return rows;
        });
        Map<Long, ScanLanguages> languages = byRepository(n.get("languages"),
                l -> new ScanLanguages(languages(l, "detected"), languages(l, "sastRules")));
        Map<Long, ReviewFacts> reviews = byRepository(n.get("reviews"), r -> switch (r.get("type").asText()) {
            case "suspended" -> new ReviewSuspended(optLook(r, "look"), r.get("why").asText());
            case "unlinked" -> new ReviewUnlinked(look(r.get("look")), r.get("why").asText());
            case "unreadable" -> new ReviewUnreadable(look(r.get("look")), r.get("why").asText());
            default -> new ReviewRead(look(r.get("look")), ChangeReviewEvidence.read(r.get("evidence").toString()));
        });
        return new MeasurementFacts(repositories, scopes, counts, scheduled, coverage, tests, components, languages, reviews);
    }

    static String look(String source, long id, String at) {
        return "{\"source\":\"" + source + "\",\"id\":" + id + ",\"at\":\"" + at + "\",\"digest\":\"d" + id + "\"}";
    }

    public static void main(String[] args) throws Exception {
        String recent = "2026-09-29T08:00:00Z";
        String old = "2026-08-01T08:00:00Z";
        String[][] cases = {
            // no repository
            {"{\"kind\":\"dependency_analysis\",\"maxAgeDays\":7,\"requireSchedule\":false}", "{\"repositoryIds\":[]}"},
            // dependency analysis: examined with SBOM and schedule, one without SBOM, stale, step absent, unrecorded, never
            {"{\"kind\":\"dependency_analysis\",\"maxAgeDays\":7,\"requireSchedule\":true,\"thresholds\":{\"critical\":{\"maxOpen\":0},\"high\":{\"maxOpen\":1,\"minResolvedRatio\":0.5}}}",
             "{\"repositoryIds\":[2,1],\"scopes\":{\"builtin:vulnerability\":{\"1\":{\"type\":\"scanned\",\"newestProducing\":" + look("scan", 11, recent) + ",\"sbomStored\":true,\"recordedWithinAge\":1,\"unrecordedWithinAge\":0},\"2\":{\"type\":\"scanned\",\"newestProducing\":" + look("scan", 12, recent) + ",\"sbomStored\":false,\"recordedWithinAge\":1,\"unrecordedWithinAge\":0}}},\"counts\":{\"builtin:vulnerability\":{\"1\":[{\"severity\":\"high\",\"state\":\"open\",\"count\":2},{\"severity\":\"high\",\"state\":\"resolved\",\"count\":1},{\"severity\":\"CRITICAL\",\"state\":\"resolved\",\"count\":3}]}},\"scheduled\":{\"1\":true,\"2\":false}}"},
            {"{\"kind\":\"dependency_analysis\",\"maxAgeDays\":7,\"requireSchedule\":false}",
             "{\"repositoryIds\":[1,2,3,4],\"scopes\":{\"builtin:vulnerability\":{\"1\":{\"type\":\"scanned\",\"newestProducing\":" + look("scan", 11, old) + ",\"sbomStored\":true,\"recordedWithinAge\":0,\"unrecordedWithinAge\":0},\"2\":{\"type\":\"scanned\",\"newestProducing\":" + look("scan", 12, old) + ",\"sbomStored\":true,\"recordedWithinAge\":2,\"unrecordedWithinAge\":0},\"3\":{\"type\":\"scanned\",\"sbomStored\":false,\"recordedWithinAge\":0,\"unrecordedWithinAge\":1}}}}"},
            // findings: sast with languages, a plugin refused, an import unrecorded
            {"{\"kind\":\"findings_threshold\",\"maxAgeDays\":7,\"scopes\":[\"builtin:sast\",\"plugin:semgrep-pro\",\"import:quality/sonarqube\"],\"thresholds\":{\"high\":{\"maxOpen\":2}}}",
             "{\"repositoryIds\":[1,2],\"scopes\":{\"builtin:sast\":{\"1\":{\"type\":\"scanned\",\"newestProducing\":" + look("scan", 11, recent) + ",\"sbomStored\":false,\"recordedWithinAge\":1,\"unrecordedWithinAge\":0},\"2\":{\"type\":\"scanned\",\"newestProducing\":" + look("scan", 12, recent) + ",\"sbomStored\":false,\"recordedWithinAge\":1,\"unrecordedWithinAge\":0}},\"plugin:semgrep-pro\":{\"1\":{\"type\":\"pluginRuns\",\"withinAge\":[{\"scan\":" + look("scan", 11, recent) + ",\"state\":\"REFUSED_UNSIGNED\"}],\"scansWithinAge\":1,\"namedBefore\":false}},\"import:quality/sonarqube\":{\"2\":{\"type\":\"imported\",\"unrecordedWithinAge\":true}}},\"languages\":{\"11\":{\"detected\":[\"java\",\"yaml\"],\"sastRules\":[\"java\"]},\"12\":{\"detected\":[\"java\",\"python\"],\"sastRules\":[\"java\"]}}}"},
            // findings: every scope examined, thresholds judged
            {"{\"kind\":\"findings_threshold\",\"maxAgeDays\":7,\"scopes\":[\"builtin:secret\",\"plugin:semgrep-pro\"],\"thresholds\":{\"critical\":{\"maxOpen\":0},\"medium\":{\"minResolvedRatio\":0.6}}}",
             "{\"repositoryIds\":[1],\"scopes\":{\"builtin:secret\":{\"1\":{\"type\":\"scanned\",\"newestProducing\":" + look("scan", 21, recent) + ",\"sbomStored\":false,\"recordedWithinAge\":1,\"unrecordedWithinAge\":0}},\"plugin:semgrep-pro\":{\"1\":{\"type\":\"pluginRuns\",\"withinAge\":[{\"scan\":" + look("scan", 21, recent) + ",\"state\":\"PRODUCED\",\"reads\":[\"java\",\"kotlin\"]},{\"scan\":" + look("scan", 20, "2026-09-28T08:00:00Z") + ",\"state\":\"ABSENT\"}],\"scansWithinAge\":2,\"namedBefore\":true}}},\"counts\":{\"builtin:secret\":{\"1\":[{\"severity\":\"critical\",\"state\":\"open\",\"count\":1}]},\"plugin:semgrep-pro\":{\"1\":[{\"severity\":\"medium\",\"state\":\"open\",\"count\":2},{\"severity\":\"medium\",\"state\":\"resolved\",\"count\":3}]}},\"languages\":{\"21\":{\"detected\":[\"java\",\"python\",\"json\"]}}}"},
            // a plugin that applies nowhere
            {"{\"kind\":\"findings_threshold\",\"maxAgeDays\":7,\"scopes\":[\"plugin:semgrep-pro\"],\"thresholds\":{\"high\":{\"maxOpen\":0}}}",
             "{\"repositoryIds\":[1],\"scopes\":{\"plugin:semgrep-pro\":{\"1\":{\"type\":\"pluginRuns\",\"withinAge\":[{\"scan\":" + look("scan", 21, recent) + ",\"state\":\"NOT_APPLICABLE\"}],\"scansWithinAge\":1,\"namedBefore\":false}}}}"},
            // coverage per repository, weighted, branch, scoped
            {"{\"kind\":\"coverage_threshold\",\"maxAgeDays\":14,\"metric\":\"line\",\"minimumRatio\":0.8,\"aggregation\":\"per_repository\"}",
             "{\"repositoryIds\":[1,2,3],\"coverage\":{\"1\":{\"look\":" + look("coverage_import", 31, recent) + ",\"linesCovered\":85,\"linesTotal\":100,\"packages\":{\"type\":\"notRead\"}},\"2\":{\"look\":" + look("coverage_import", 32, recent) + ",\"linesCovered\":70,\"linesTotal\":100,\"packages\":{\"type\":\"notRead\"}},\"3\":{\"look\":" + look("coverage_import", 33, recent) + ",\"linesCovered\":0,\"linesTotal\":0,\"packages\":{\"type\":\"notRead\"}}}}"},
            {"{\"kind\":\"coverage_threshold\",\"maxAgeDays\":14,\"metric\":\"line\",\"minimumRatio\":0.755,\"aggregation\":\"project_weighted\"}",
             "{\"repositoryIds\":[1,2],\"coverage\":{\"1\":{\"look\":" + look("coverage_import", 31, recent) + ",\"linesCovered\":85,\"linesTotal\":100,\"packages\":{\"type\":\"notRead\"}},\"2\":{\"look\":" + look("coverage_import", 32, "2026-09-25T00:00:00Z") + ",\"linesCovered\":70,\"linesTotal\":100,\"packages\":{\"type\":\"notRead\"}}}}"},
            {"{\"kind\":\"coverage_threshold\",\"maxAgeDays\":14,\"metric\":\"branch\",\"minimumRatio\":1,\"aggregation\":\"per_repository\"}",
             "{\"repositoryIds\":[1,2],\"coverage\":{\"1\":{\"look\":" + look("coverage_import", 31, recent) + ",\"linesCovered\":85,\"linesTotal\":100,\"packages\":{\"type\":\"notRead\"}},\"2\":{\"look\":" + look("coverage_import", 32, old) + ",\"linesCovered\":70,\"linesTotal\":100,\"branchesCovered\":4,\"branchesTotal\":4,\"packages\":{\"type\":\"notRead\"}}}}"},
            {"{\"kind\":\"coverage_threshold\",\"maxAgeDays\":14,\"metric\":\"line\",\"minimumRatio\":0.5,\"aggregation\":\"per_repository\",\"scope\":{\"include\":[\"**/service/**\"]}}",
             "{\"repositoryIds\":[1,2,3,4],\"coverage\":{\"1\":{\"look\":" + look("coverage_import", 31, recent) + ",\"linesCovered\":85,\"linesTotal\":100,\"packages\":{\"type\":\"kept\",\"packages\":[{\"path\":\"org/service\",\"linesCovered\":6,\"linesTotal\":10},{\"path\":\"org/web\",\"linesCovered\":0,\"linesTotal\":90}]}},\"2\":{\"look\":" + look("coverage_import", 32, recent) + ",\"linesCovered\":1,\"linesTotal\":1,\"packages\":{\"type\":\"unrecorded\"}},\"3\":{\"look\":" + look("coverage_import", 33, recent) + ",\"linesCovered\":1,\"linesTotal\":1,\"packages\":{\"type\":\"notKept\",\"why\":\"the report held more packages than are kept\"}},\"4\":{\"look\":" + look("coverage_import", 34, recent) + ",\"linesCovered\":1,\"linesTotal\":1,\"packages\":{\"type\":\"kept\",\"packages\":[{\"path\":\"org/web\",\"linesCovered\":1,\"linesTotal\":1}]}}}}"},
            {"{\"kind\":\"coverage_threshold\",\"maxAgeDays\":14,\"metric\":\"line\",\"minimumRatio\":0.5,\"aggregation\":\"per_repository\",\"scope\":{\"include\":[\"**/service/**\"]}}",
             "{\"repositoryIds\":[1],\"coverage\":{\"1\":{\"look\":" + look("coverage_import", 31, recent) + ",\"linesCovered\":85,\"linesTotal\":100,\"packages\":{\"type\":\"kept\",\"packages\":[{\"path\":\"org/service\",\"linesCovered\":6,\"linesTotal\":10}]}}}}"},
            // tests
            {"{\"kind\":\"test_suite_passed\",\"maxAgeDays\":3,\"suitePatterns\":[\"*Test\",\"*IT\"],\"minimumTests\":5}",
             "{\"repositoryIds\":[1,2,3,4],\"tests\":{\"1\":{\"look\":" + look("test_report_import", 41, recent) + ",\"suites\":[{\"name\":\"a.LedgerTest\",\"tests\":10,\"failures\":0,\"errors\":0,\"skipped\":1},{\"name\":\"a.LedgerIT\",\"tests\":3,\"failures\":1,\"errors\":0,\"skipped\":0}]},\"2\":{\"look\":" + look("test_report_import", 42, recent) + ",\"suites\":[{\"name\":\"a.LedgerTest\",\"tests\":2,\"failures\":0,\"errors\":0,\"skipped\":2},{\"name\":\"a.LedgerIT\",\"tests\":3,\"failures\":0,\"errors\":0,\"skipped\":0}]},\"3\":{\"look\":" + look("test_report_import", 43, recent) + ",\"suites\":[{\"name\":\"a.LedgerTest\",\"tests\":9,\"failures\":0,\"errors\":0,\"skipped\":0}]},\"4\":{\"look\":" + look("test_report_import", 44, old) + ",\"suites\":[]}}}"},
            {"{\"kind\":\"test_suite_passed\",\"maxAgeDays\":3,\"suitePattern\":\"*Test\",\"minimumTests\":5}",
             "{\"repositoryIds\":[1],\"tests\":{\"1\":{\"look\":" + look("test_report_import", 41, recent) + ",\"suites\":[{\"name\":\"a.LedgerTest\",\"tests\":10,\"failures\":0,\"errors\":0,\"skipped\":1}]}}}"},
            // components
            {"{\"kind\":\"component_versions\",\"maxAgeDays\":30,\"components\":[{\"purlPrefix\":\"pkg:maven/com.example/ledger\",\"versions\":[\"[1.17,2.0)\"]},{\"purlPrefix\":\"pkg:npm/left\",\"versions\":[\"1.2.0\"]},{\"purlPrefix\":\"pkg:maven/com.example\",\"versions\":[\"3.0\"]}]}",
             "{\"repositoryIds\":[1,2,3],\"scopes\":{\"builtin:vulnerability\":{\"1\":{\"type\":\"scanned\",\"newestProducing\":" + look("scan", 51, recent) + ",\"sbomStored\":true,\"recordedWithinAge\":1,\"unrecordedWithinAge\":0},\"2\":{\"type\":\"scanned\",\"newestProducing\":" + look("scan", 52, recent) + ",\"sbomStored\":false,\"recordedWithinAge\":1,\"unrecordedWithinAge\":0},\"3\":{\"type\":\"scanned\",\"newestProducing\":" + look("scan", 53, recent) + ",\"sbomStored\":true,\"recordedWithinAge\":1,\"unrecordedWithinAge\":0}}},\"components\":{\"1\":[{\"name\":\"ledger\",\"version\":\"1.18.2\",\"purl\":\"pkg:maven/com.example/ledger@1.18.2\"},{\"name\":\"ledger-api\",\"version\":\"UNKNOWN\",\"purl\":\"pkg:maven/com.example/ledger-api@UNKNOWN\"},{\"name\":\"left\",\"version\":\"1.3.0\",\"purl\":\"pkg:npm/left@1.3.0\"},{\"name\":\"left-pad\",\"version\":\"1.2.0\",\"purl\":\"pkg:npm/left-pad@1.2.0\"}],\"3\":[{\"name\":\"ledger\",\"version\":\"\",\"purl\":\"pkg:maven/com.example/ledger\"},{\"name\":\"left\",\"version\":\"1.2.0\",\"purl\":\"pkg:npm/left@1.2.0\"}]}}"},
            {"{\"kind\":\"component_present\",\"maxAgeDays\":30,\"components\":[{\"purlPrefix\":\"pkg:maven/com.example\"},{\"purlPrefix\":\"pkg:npm/z\"}]}",
             "{\"repositoryIds\":[1],\"scopes\":{\"builtin:vulnerability\":{\"1\":{\"type\":\"scanned\",\"newestProducing\":" + look("scan", 51, recent) + ",\"sbomStored\":true,\"recordedWithinAge\":1,\"unrecordedWithinAge\":0}}},\"components\":{\"1\":[{\"name\":\"ledger\",\"version\":\"1.18.2\",\"purl\":\"pkg:maven/com.example/ledger@1.18.2\"},{\"name\":\"ledger\",\"version\":\"1.17.0\",\"purl\":\"pkg:maven/com.example/ledger@1.17.0\"},{\"name\":\"api\",\"purl\":\"pkg:maven/com.example/api\"}]}}"},
            {"{\"kind\":\"component_present\",\"maxAgeDays\":30,\"components\":[{\"purlPrefix\":\"pkg:maven/com.example\"}]}",
             "{\"repositoryIds\":[1],\"scopes\":{\"builtin:vulnerability\":{\"1\":{\"type\":\"scanned\",\"newestProducing\":" + look("scan", 51, recent) + ",\"sbomStored\":true,\"recordedWithinAge\":1,\"unrecordedWithinAge\":0}}},\"components\":{\"1\":[{\"name\":\"ledger\",\"version\":\"1.18.2\",\"purl\":\"pkg:maven/com.example/ledger@1.18.2\"}]}}"},
            // change review
            {"{\"kind\":\"change_review\",\"maxAgeDays\":2,\"minimumApprovals\":1,\"windowDays\":30,\"minimumRatio\":0.9}",
             "{\"repositoryIds\":[1,2,3,4,5,6],\"reviews\":{\"1\":{\"type\":\"read\",\"look\":" + look("forge_review", 61, recent) + ",\"evidence\":{\"forge\":\"GITLAB\",\"project\":\"acme/ledger\",\"branch\":\"main\",\"windowDays\":30,\"settings\":{\"requiredApprovals\":0,\"authorApprovalPrevented\":false,\"directPushRefused\":true,\"described\":\"0 approvals required\"},\"settingsUnread\":null,\"history\":{\"complete\":true,\"changes\":[{\"reference\":\"!1\",\"mergedAt\":\"2026-09-20T00:00:00Z\",\"peerApprovals\":1,\"authorApproved\":true},{\"reference\":\"!2\",\"mergedAt\":\"2026-09-21T00:00:00Z\",\"peerApprovals\":0,\"authorApproved\":false},{\"reference\":\"!0\",\"mergedAt\":\"2026-08-01T00:00:00Z\",\"peerApprovals\":0,\"authorApproved\":false}]},\"historyUnread\":null}},\"2\":{\"type\":\"read\",\"look\":" + look("forge_review", 62, recent) + ",\"evidence\":{\"forge\":\"github\",\"project\":\"acme/web\",\"branch\":\"main\",\"windowDays\":30,\"settings\":{\"requiredApprovals\":2,\"authorApprovalPrevented\":true,\"directPushRefused\":true,\"described\":\"2 approvals, author excluded, push refused\"},\"settingsUnread\":null,\"history\":null,\"historyUnread\":\"not asked\"}},\"3\":{\"type\":\"suspended\",\"why\":\"the forge.gitlab integration is disabled\"},\"4\":{\"type\":\"unreadable\",\"look\":" + look("forge_review", 64, recent) + ",\"why\":\"401\"},\"5\":{\"type\":\"read\",\"look\":" + look("forge_review", 65, recent) + ",\"evidence\":{\"forge\":\"github\",\"project\":\"acme/x\",\"branch\":\"main\",\"windowDays\":7,\"settings\":null,\"settingsUnread\":\"forbidden\",\"history\":{\"complete\":true,\"changes\":[]},\"historyUnread\":null}}}}"},
            {"{\"kind\":\"change_review\",\"maxAgeDays\":2,\"minimumApprovals\":1,\"windowDays\":30,\"minimumRatio\":1,\"branch\":\"release\"}",
             "{\"repositoryIds\":[2],\"reviews\":{\"2\":{\"type\":\"read\",\"look\":" + look("forge_review", 62, recent) + ",\"evidence\":{\"forge\":\"github\",\"project\":\"acme/web\",\"branch\":\"release\",\"windowDays\":30,\"settings\":{\"requiredApprovals\":2,\"authorApprovalPrevented\":true,\"directPushRefused\":true,\"described\":\"2 approvals, author excluded, push refused\"},\"settingsUnread\":null,\"history\":null,\"historyUnread\":\"not asked\"}}}}"},
        };
        System.out.println("pub const MEASUREMENTS: &[(&str, &str, &str, &str)] = &[");
        for (String[] c : cases) {
            ChecklistRule rule = ChecklistRule.parse(JSON.readTree(c[0]));
            Measurement measured = RuleEvaluation.evaluate(rule, facts(JSON.readTree(c[1])), NOW);
            System.out.println("    (" + q(c[0]) + ", " + q(c[1]) + ", " + q(measured.evidenceJson()) + ", "
                    + q(measured.evidenceDigest()) + "),");
        }
        System.out.println("];");
    }
}
