// Writes `../ingest_rules.jsonl` and `../sarif_reports.jsonl`: what the Java 1.0 control plane made of a scan's
// result — which findings, of which type, under which identifier, purl, package and path, and the fingerprint
// its backlog gave each — computed by its own classes, not by a re-reading of them.
//
// What runs is Java's: `ScanIngestor.ingest` on the body an agent posts, its licence source (`LicenseService`),
// its end-of-life source (`EndOfLifeService`, the catalogue's answers given here instead of fetched),
// `IssueSyncService.fingerprintOf` on each finding the backlog is handed, and `SarifReport.read`. Only the
// database and the network are stood in for: two repositories, the outbound client, the clock.
//
// The Java tree left this branch; its sources are in the history at d0d24f642, with their Gradle build. To
// regenerate — never edit the golden files — from the repository's root:
//
//   S=$(mktemp -d); git archive d0d24f642 vectispire-java | tar -x -C "$S"
//   D=$PWD/vectispire-rust/crates/vectispire-domain/tests/golden
//   (cd "$S/vectispire-java" && ./gradlew --offline -q -I "$D/drivers/ingest-rules.init.gradle" \
//       -Ddriver="$D/drivers/IngestRules.java" -Dgolden="$D" \
//       -Dfixtures="$PWD/../vectispire-rust/crates/vectispire-scanning/tests/fixtures" :vectispire-core:ingestRules)
//
// (`-Dfixtures` is an absolute path to `crates/vectispire-scanning/tests/fixtures`; `--offline` needs the
// dependencies of the Java build in Gradle's cache, drop it otherwise.)
//
// The cases named `scanner:<file>` take their body from `scanners.golden.txt`: what Java's scanner classes read
// from the real output of the pinned syft, grype, gitleaks, checkov and semgrep. With them the chain from a
// scanner's own JSON to an issue's fingerprint is Java's at both steps. Every other case is one rule the identity
// turns on. A case added here is a case `ingest_rules_match_the_jvm` or `sarif_reports_match_the_jvm`
// (tests/regression.rs) then holds Rust to.

import com.asmolabs.vectispire.common.domain.issues.FindingType;
import com.asmolabs.vectispire.common.domain.sarif.InvalidSarifException;
import com.asmolabs.vectispire.common.domain.sarif.SarifFinding;
import com.asmolabs.vectispire.common.domain.sarif.SarifReport;
import com.asmolabs.vectispire.common.domain.settings.Setting;
import com.asmolabs.vectispire.common.domain.targets.ScanTarget;
import com.asmolabs.vectispire.common.scanning.ScanArtifacts;
import com.asmolabs.vectispire.core.issues.IssueSyncService;
import com.asmolabs.vectispire.core.outbound.OutboundJson;
import com.asmolabs.vectispire.common.domain.net.OutboundPolicy;
import com.asmolabs.vectispire.core.scanning.ObservedFinding;
import com.asmolabs.vectispire.core.scanning.ScanIngestor;
import com.asmolabs.vectispire.core.scanning.internal.LicenseService;
import com.asmolabs.vectispire.core.scanning.persistence.FindingRepository;
import com.asmolabs.vectispire.core.scanning.persistence.ScanEntity;
import com.asmolabs.vectispire.core.settings.SettingsService;
import com.asmolabs.vectispire.core.settings.persistence.SettingEntity;
import com.asmolabs.vectispire.core.settings.persistence.SettingRepository;
import com.asmolabs.vectispire.core.threatintel.internal.EndOfLifeService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.datatype.jdk8.Jdk8Module;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import java.io.PrintStream;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

public final class IngestRules {

    /** The agent's mapper, as `AgentProtocolService` reads a result body. */
    private static final ObjectMapper AGENT = JsonMapper.builder()
            .addModule(new Jdk8Module())
            .addModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
            .build();

    private static final ObjectMapper LINES = new ObjectMapper();
    private static final String DIGEST = "d".repeat(64);
    private static final String API = "https://endoflife.date/api/v1";

    private static PrintStream out;
    private static Method fingerprintOf;

    /** The catalogue's answers for one case. A product not given is a 404: an answer, not a failure. */
    private record Catalogue(String now, String warnDays, String index, Map<String, String> products) {}

    public static void main(String[] args) throws Exception {
        Path fixtures = Path.of(args[0]);
        Path golden = Path.of(args[1]);
        fingerprintOf = IssueSyncService.class.getDeclaredMethod("fingerprintOf", ScanTarget.class, ObservedFinding.class);
        fingerprintOf.setAccessible(true);

        out = new PrintStream(Files.newOutputStream(golden.resolve("ingest_rules.jsonl")), false, StandardCharsets.UTF_8);
        scanners(fixtures);
        rules();
        out.close();

        out = new PrintStream(Files.newOutputStream(golden.resolve("sarif_reports.jsonl")), false, StandardCharsets.UTF_8);
        sarif();
        out.close();
    }

    // ---- from a scanner's own output to the fingerprint

    /** The body Java's scanner classes wrote for each real scanner output, ingested as it is. */
    private static void scanners(Path fixtures) throws Exception {
        List<String> lines = Files.readAllLines(fixtures.resolve("scanners.golden.txt"), StandardCharsets.UTF_8);
        Map<String, String> bodies = new HashMap<>();
        for (int i = 0; i + 1 < lines.size(); i += 2) {
            bodies.put(lines.get(i).substring(3), lines.get(i + 1));
        }
        // The SBOM is syft's on the fixture workspace; the list forbids a licence it carries, and the catalogue
        // knows one of its packages.
        Catalogue django = new Catalogue(
                "2026-01-01T00:00:00Z",
                null,
                "{\"result\":[{\"identifier\":\"pkg:pypi/django\",\"product\":{\"name\":\"django\"}}]}",
                Map.of("django", "{\"result\":{\"releases\":["
                        + "{\"name\":\"5.2\",\"isEol\":false,\"isMaintained\":true,\"latest\":{\"name\":\"5.2.9\"}},"
                        + "{\"name\":\"1.11\",\"eolFrom\":\"2020-04-01\",\"isEol\":true,\"isMaintained\":false}]}}"));
        ingest("scanner:syft.json", "repo:42", bodies.get("syft.json"), "bsd-3-clause, mit, apache-2.0", django, "syft.json");
        for (String name : List.of("grype.json", "grype-edges.json", "gitleaks.json", "gitleaks-edges.json")) {
            ingest("scanner:" + name, "repo:42", bodies.get(name), null, null, name);
        }
        for (String name : List.of("checkov:checkov.json", "checkov:checkov.json@infra", "checkov:checkov-edges.json",
                "semgrep:semgrep.json", "semgrep:semgrep.json@infra", "semgrep:semgrep-edges.json")) {
            ingest("scanner:" + name, "repo:42", bodies.get(name), null, null, name);
        }
        // The same vulnerabilities on an image: the target enters the fingerprint.
        ingest("scanner:grype.json on an image", "container:7", bodies.get("grype.json"), null, null, "grype.json");
    }

    // ---- one rule at a time

    private static void rules() throws Exception {
        ingest("nothing ran", "repo:42", "{}", null, null, null);

        // The package's place in a vulnerability: the purl, else the name.
        ingest("vulnerabilities, with and without a purl", "repo:42", """
                {"dependencies":[
                  {"identifier":"CVE-2024-1","severity":"HIGH","packageName":"openssl","installedVersion":"1.1.1","purl":"pkg:generic/openssl@1.1.1"},
                  {"identifier":"CVE-2024-1","severity":"HIGH","packageName":"openssl","installedVersion":"1.1.1"},
                  {"identifier":"CVE-2024-1","severity":"HIGH","packageName":"openssl","installedVersion":"1.1.1","purl":""},
                  {"identifier":"CVE-2024-1","severity":"HIGH","packageName":"OpenSSL","installedVersion":"1.1.1"},
                  {"identifier":"cve-2024-1","severity":"LOW","packageName":"openssl"},
                  {"identifier":"GHSA-aaaa-bbbb-cccc","severity":"CRITICAL","packageName":"lib","purl":"pkg:deb/debian/lib@1.0?arch=arm64&distro=debian-12"},
                  {"identifier":"GHSA-aaaa-bbbb-cccc","severity":"CRITICAL","packageName":"lib","purl":"pkg:deb/debian/lib@1.0?arch=amd64&distro=debian-12"},
                  {"severity":"LOW","packageName":"no-identifier"}]}""", null, null, null);

        // A secret's place is its file and line; the first rule there is the finding, the others are dropped.
        ingest("secrets, one per place", "repo:42", """
                {"secrets":[
                  {"rule":"aws-key","file":"app.py","line":12},
                  {"rule":"generic-api-key","file":"app.py","line":12},
                  {"rule":"aws-key","file":"app.py","line":13},
                  {"rule":"aws-key","file":"App.py","line":12},
                  {"rule":"aws-key","line":1},
                  {"rule":"other","file":"","line":1},
                  {"rule":"aws-key","file":"services/api/app.py","line":12},
                  {"rule":"private-key","file":"clés/secrète.pem","line":1},
                  {"rule":"private-key","file":"with space/a b.pem","line":0}]}""", null, null, null);

        // `security`, exactly, is the security backlog; anything else is quality.
        ingest("source analysis, by the rule's category", "repo:42", """
                {"sast":[
                  {"ruleId":"r1","category":"security","severity":"HIGH","confidence":"HIGH","file":"a.py","line":1,"message":"eval"},
                  {"ruleId":"r2","category":"maintainability","severity":"LOW","file":"b.py","line":2},
                  {"ruleId":"r3","severity":"LOW","file":"c.py","line":3},
                  {"ruleId":"r4","category":"Security","severity":"LOW","file":"d.py","line":4},
                  {"ruleId":"r5","category":" security","severity":"LOW","file":"e.py","line":5},
                  {"ruleId":"r6","category":"","severity":"LOW","file":"f.py","line":6},
                  {"ruleId":"r1","category":"security","severity":"HIGH","confidence":"LOW","file":"a.py","line":9},
                  {"ruleId":"r1","category":"correctness","severity":"HIGH","file":"a.py","line":1},
                  {"ruleId":"vectispire.python.eval-on-input","category":"security","severity":"MEDIUM","file":"src/app/main.py","line":7}]}""",
                null, null, null);

        ingest("infrastructure checks", "container:7", """
                {"iac":[
                  {"checkId":"CKV_AWS_18","checkName":"logging","file":"infra/main.tf","line":1,"guideline":"https://docs/18","resource":"aws_s3_bucket.data"},
                  {"checkId":"CKV_AWS_18","checkName":"logging","file":"infra/other.tf","line":1},
                  {"checkId":"ckv_aws_18","checkName":"logging","file":"infra/main.tf","line":4},
                  {"checkId":"CKV_K8S_1","checkName":"no file"}]}""", null, null, null);

        // A plugin's findings are its own: the tool key is the plugin's id, and only a plugin that produced
        // a report is in the scope.
        ingest("plugins, each in its own scope", "repo:42", """
                {"plugins":[
                  {"state":"produced","pluginId":"acme-lint","manifestDigest":"%1$s","toolName":"acme","toolVersion":"4.2",
                   "findings":[{"ruleId":"ACME001","severity":"HIGH","file":"src/a.py","line":3,"message":"m"},
                               {"ruleId":"ACME002"},
                               {"ruleId":"ACME001","file":"src/a.py","line":90}]},
                  {"state":"produced","pluginId":"other-lint","manifestDigest":"%1$s","toolName":"acme","toolVersion":"1",
                   "findings":[{"ruleId":"ACME001","severity":"LOW","file":"src/a.py","line":3}]},
                  {"state":"produced","pluginId":"clean","manifestDigest":"%1$s","toolName":"t","toolVersion":"1","findings":[]},
                  {"state":"not_applicable","pluginId":"elsewhere","manifestDigest":"%1$s","languages":["go"]},
                  {"state":"absent","pluginId":"broken","manifestDigest":"%1$s","reason":"exit 2"}]}""".formatted(DIGEST),
                null, null, null);

        // The identity is hashed from the whole values, before any column clips them.
        String longRule = "rule-" + "x".repeat(300);
        String longPath = "src/" + "d/".repeat(300) + "a.py";
        ingest("values longer than their columns", "repo:42",
                "{\"secrets\":[{\"rule\":\"" + longRule + "\",\"file\":\"" + longPath + "\",\"line\":1},"
                        + "{\"rule\":\"" + longRule + "y\",\"file\":\"" + longPath + "\",\"line\":2}],"
                        + "\"dependencies\":[{\"identifier\":\"CVE-2024-9\",\"severity\":\"LOW\",\"packageName\":\"p\","
                        + "\"purl\":\"pkg:npm/" + "n".repeat(300) + "@1\"}]}",
                null, null, null);

        // A forbidden licence is reported under the spelling the SBOM gives it, whatever the list's.
        String licences = """
                {"sbom":{"artifacts":[
                  {"id":"a1","name":"lib-a","version":"1.0","purl":"pkg:npm/lib-a@1.0","licenses":["GPL-3.0-only"]},
                  {"id":"b1","name":"lib-b","version":"2.0","purl":"pkg:npm/lib-b@2.0","licenses":[{"value":"gpl-3.0-only"}]},
                  {"id":"c1","name":"lib-c","version":"3.0","licenses":["MIT"]},
                  {"id":"d1","name":"lib-d","version":"4.0","licenses":[{"value":"GPL-3.0-only"},{"spdxExpression":"AGPL-3.0-or-later"}]},
                  {"id":"e1","name":"lib-e","version":"5.0","purl":"pkg:npm/lib-e@5.0","licenses":["Apache-2.0 OR GPL-3.0-only"]},
                  {"id":"f1","name":"lib-a","version":"1.1","purl":"pkg:npm/lib-a@1.1","licenses":["GPL-3.0-only"]}],
                 "artifactRelationships":[{"type":"dependency-of","parent":"b1","child":"a1"}]}}""";
        ingest("licences, a list in lower case", "repo:42", licences, "gpl-3.0-only, agpl-3.0-or-later", null, null);
        ingest("licences, a list in upper case", "repo:42", licences, " GPL-3.0-ONLY ,MIT,, ", null, null);
        // Entries are separated by commas alone: two lines are one entry, which no licence is.
        ingest("licences, a list written on two lines", "repo:42", licences, "GPL-3.0-ONLY\nMIT", null, null);
        ingest("licences, an empty list", "repo:42", licences, "", null, null);
        ingest("licences, an SBOM that is not a catalogue", "repo:42", "{\"sbom\":{\"bomFormat\":\"CycloneDX\"}}", "mit", null, null);

        // End of life: `EOL-<product>-<cycle>`, one finding per cycle, the distribution first.
        String image = """
                {"sbom":{"distro":{"id":"debian","versionID":"10","version":"10 (buster)","prettyName":"Debian GNU/Linux 10 (buster)"},
                 "artifacts":[
                  {"id":"p1","name":"python3.9","version":"3.9.1","purl":"pkg:deb/debian/python3.9@3.9.1?arch=amd64&distro=debian-10"},
                  {"id":"p2","name":"python","version":"3.9.18","purl":"pkg:generic/python@3.9.18"},
                  {"id":"p3","name":"php","version":"٨.٠.٣٠","purl":"pkg:generic/php@8"},
                  {"id":"n1","name":"node","version":"22.1.0","purl":"pkg:generic/node@22.1.0"},
                  {"id":"n2","name":"nodejs","version":"16.20.2","purl":"PKG:Generic/Node@16.20.2"},
                  {"id":"u1","name":"unknown","version":"1.0","purl":"pkg:generic/unknown@1.0"},
                  {"id":"v1","name":"no-version","purl":"pkg:generic/python"},
                  {"id":"q1","name":"no-purl","version":"3.9.1"}]}}""";
        String index = """
                {"result":[
                  {"identifier":"pkg:deb/debian/python3.9","product":{"name":"python"}},
                  {"identifier":"pkg:generic/python","product":{"name":"python"}},
                  {"identifier":"pkg:generic/node","product":{"name":"nodejs"}},
                  {"identifier":"pkg:generic/php","product":{"name":" php "}},
                  {"identifier":"pkg:generic/unknown","product":{"name":"not-in-the-catalogue"}}]}""";
        // A version in another script's digits is read as Java reads it: php ٨.٠.٣٠ is of the cycle 8.0.
        Map<String, String> products = Map.of(
                "php", """
                        {"result":{"releases":[
                          {"name":"8.4","isEol":false,"isMaintained":true,"latest":{"name":"8.4.2"}},
                          {"name":"8.0","eolFrom":"2023-11-26","isEol":true,"isMaintained":false}]}}""",
                "debian", """
                        {"result":{"releases":[
                          {"name":"12","isEol":false,"isMaintained":true,"latest":{"name":"12.9"}},
                          {"name":"10","eolFrom":"2022-09-10","isEol":true,"isMaintained":false}]}}""",
                "python", """
                        {"result":{"releases":[
                          {"name":"3.13","isEol":false,"isMaintained":true,"latest":{"name":"3.13.1"}},
                          {"name":"3.9","eolFrom":"2025-10-31","isEol":true,"isMaintained":false}]}}""",
                "nodejs", """
                        {"result":{"releases":[
                          {"name":"22","eolFrom":"2027-04-30","isEol":false,"isMaintained":true,"latest":{"name":"22.12.0"}},
                          {"name":"16","eolFrom":"2023-09-11","isEol":true,"isMaintained":false}]}}""");
        ingest("end of life, a distribution and its packages", "container:7", image, null,
                new Catalogue("2026-01-01T00:00:00Z", null, index, products), null);
        // Inside the warning window: node 22 ends within 500 days of the day.
        ingest("end of life, a wider warning window", "container:7", image, null,
                new Catalogue("2026-01-01T00:00:00Z", "500", index, products), null);
        ingest("end of life, a catalogue that knows nothing", "container:7", image, null,
                new Catalogue("2026-01-01T00:00:00Z", null, "{\"result\":[]}", Map.of()), null);
        ingest("end of life and licences together", "container:7", image.replace("\"version\":\"3.9.18\"",
                        "\"version\":\"3.9.18\",\"licenses\":[\"PSF-2.0\"]"), "psf-2.0",
                new Catalogue("2026-01-01T00:00:00Z", null, index, products), null);
    }

    private static void ingest(String id, String target, String body, String blocklist, Catalogue catalogue, String fixture)
            throws Exception {
        Instant now = Instant.parse(catalogue == null ? "2026-01-01T00:00:00Z" : catalogue.now());
        Clock clock = Clock.fixed(now, ZoneOffset.UTC);
        Map<String, String> stored = new HashMap<>();
        if (blocklist != null) {
            stored.put(Setting.LICENSE_BLOCKLIST.key(), blocklist);
        }
        if (catalogue != null && catalogue.warnDays() != null) {
            stored.put(Setting.EOL_WARN_DAYS.key(), catalogue.warnDays());
        }
        SettingsService settings = new SettingsService(settings(stored));

        ScanEntity scan = new ScanEntity();
        scan.setId(7L);
        ScanTarget scanned;
        long targetId = Long.parseLong(target.substring(target.indexOf(':') + 1));
        if (target.startsWith("repo:")) {
            scan.setRepoId(targetId);
            scanned = new ScanTarget.Repository(targetId);
        } else {
            scan.setContainerId(targetId);
            scanned = new ScanTarget.Container(targetId);
        }

        List<ScanIngestor.Observation> handed = new ArrayList<>();
        ScanIngestor.Backlog backlog = observation -> {
            handed.add(observation);
            return new ScanIngestor.Reconciliation(0, 0, 0, 0,
                    observation.findings().stream().map(finding -> 0L).toList());
        };
        ScanIngestor.InventorySink inventory = new ScanIngestor.InventorySink() {
            @Override
            public void components(com.asmolabs.vectispire.core.scanning.ScanOrigin origin, JsonNode sbom,
                    com.asmolabs.vectispire.common.domain.dependencies.DependencyGraph graph) {}

            @Override
            public void apis(long scanId, Long repositoryId,
                    Optional<List<com.asmolabs.vectispire.common.domain.apis.ApiEndpoint>> endpoints,
                    Optional<List<com.asmolabs.vectispire.common.domain.apis.ApiContract>> contracts) {}
        };
        Optional<ScanIngestor.EndOfLifeSource> endOfLife = catalogue == null
                ? Optional.empty()
                : Optional.of(new EndOfLifeService(settings, answers(catalogue), clock));
        // Java's licence source is always there: without a list it finds nothing, and still declares the type.
        Optional<ScanIngestor.LicenseSource> licences =
                blocklist == null ? Optional.empty() : Optional.of(new LicenseService(settings, clock));
        ScanIngestor ingestor =
                new ScanIngestor(backlog, findingRows(), Optional.empty(), endOfLife, licences, inventory, clock);

        ingestor.ingest(scan, AGENT.readValue(body, ScanArtifacts.class));
        ScanIngestor.Observation observation = handed.get(0);

        Map<String, Object> line = new LinkedHashMap<>();
        line.put("id", id);
        line.put("fixture", fixture);
        line.put("target", target);
        line.put("body", body);
        line.put("blocklist", blocklist);
        if (catalogue == null) {
            line.put("endOfLife", null);
        } else {
            Map<String, Object> given = new LinkedHashMap<>();
            given.put("now", catalogue.now());
            given.put("warnDays", catalogue.warnDays());
            given.put("index", catalogue.index());
            given.put("products", new java.util.TreeMap<>(catalogue.products()));
            line.put("endOfLife", given);
        }
        List<Map<String, Object>> findings = new ArrayList<>();
        for (ObservedFinding finding : observation.findings()) {
            Map<String, Object> one = new LinkedHashMap<>();
            one.put("type", finding.type());
            one.put("source", finding.source());
            one.put("identifier", finding.identifier());
            one.put("severity", finding.severity());
            one.put("packageName", finding.packageName());
            one.put("packageVersion", finding.packageVersion());
            one.put("purl", finding.purl());
            one.put("filePath", finding.filePath());
            one.put("line", finding.line());
            one.put("tool", finding.tool());
            one.put("fingerprint", fingerprintOf.invoke(null, scanned, finding));
            findings.add(one);
        }
        line.put("findings", findings);
        line.put("scannedTypes", observation.scannedTypes().stream().map(FindingType::wireName).sorted().toList());
        line.put("scannedTools", observation.scannedTools().stream().sorted().toList());
        line.put("examinedTypes", scan.getExaminedTypes());
        out.println(LINES.writeValueAsString(line));
    }

    /** The settings table: the rows of one case, the catalogue's default for the others. */
    private static SettingRepository settings(Map<String, String> stored) {
        return (SettingRepository) Proxy.newProxyInstance(
                IngestRules.class.getClassLoader(), new Class<?>[] {SettingRepository.class}, (proxy, method, args) -> {
                    if (!method.getName().equals("findById")) {
                        throw new UnsupportedOperationException(method.getName());
                    }
                    String key = (String) args[0];
                    if (!stored.containsKey(key)) {
                        return Optional.empty();
                    }
                    SettingEntity row = new SettingEntity();
                    row.setKey(key);
                    row.setValue(stored.get(key));
                    return Optional.of(row);
                });
    }

    /** The findings table: written to, never read. */
    private static FindingRepository findingRows() {
        return (FindingRepository) Proxy.newProxyInstance(
                IngestRules.class.getClassLoader(), new Class<?>[] {FindingRepository.class}, (proxy, method, args) -> {
                    if (!method.getName().equals("saveAll")) {
                        throw new UnsupportedOperationException(method.getName());
                    }
                    return args[0];
                });
    }

    /** `endoflife.date`, answered from the case: the index, a product by its name, a 404 for any other. */
    private static OutboundJson answers(Catalogue catalogue) {
        return new OutboundJson(null, null, null) {
            @Override
            public Optional<JsonNode> get(String url, OutboundPolicy policy, String label) {
                try {
                    if (url.equals(API + "/identifiers/purl/")) {
                        return Optional.of(LINES.readTree(catalogue.index()));
                    }
                    for (Map.Entry<String, String> product : catalogue.products().entrySet()) {
                        String at = API + "/products/" + URLEncoder.encode(product.getKey(), StandardCharsets.UTF_8) + "/";
                        if (url.equals(at)) {
                            return Optional.of(LINES.readTree(product.getValue()));
                        }
                    }
                    return Optional.empty();
                } catch (java.io.IOException unreadable) {
                    throw new IllegalStateException(unreadable);
                }
            }
        };
    }

    // ---- a SARIF log, read

    private static void sarif() throws Exception {
        // Which identifier a result is filed under: its own, then its rule reference's, then the rule the
        // index or the identifier names.
        String rules = """
                "rules":[{"id":"R-ZERO","shortDescription":{"text":"zero"},"defaultConfiguration":{"level":"error"}},
                         {"id":"R-ONE","fullDescription":{"text":"one"},"properties":{"security-severity":"9.1"}},
                         {"id":" R-TWO "},
                         {"name":"no id"}]""";
        report("the result's own identifier wins", List.of(), log(rules, """
                {"ruleId":"OWN","rule":{"id":"REFERENCE","index":1},"ruleIndex":0,"message":{"text":"m"}}"""));
        report("then the rule reference's identifier", List.of(), log(rules, """
                {"rule":{"id":"REFERENCE","index":1}}"""));
        report("then the rule the index names", List.of(), log(rules, """
                {"ruleIndex":1}""", """
                {"rule":{"index":0}}""", """
                {"ruleIndex":2}"""));
        report("an identifier is stripped, never folded", List.of(), log(rules, """
                {"ruleId":"  Mixed/Case.Rule  "}""", """
                {"ruleId":"mixed/case.rule"}""", """
                {"ruleId":"CWE-79/sub-rule"}"""));
        report("the identifier finds its rule for the level and the text", List.of(), log(rules, """
                {"ruleId":"R-ZERO"}""", """
                {"ruleId":"R-ONE"}""", """
                {"ruleId":"R-TWO"}""", """
                {"ruleId":"R-UNKNOWN"}"""));
        report("a blank identifier is none", List.of(), log(rules, """
                {"ruleId":"  ","rule":{"id":""},"ruleIndex":0}"""));
        report("an index of a rule without an identifier", List.of(), log(rules, """
                {"ruleIndex":3}"""));
        report("an index out of the list", List.of(), log(rules, """
                {"ruleIndex":9}"""));
        report("no rule at all", List.of(), log(rules, """
                {"message":{"text":"anonymous"}}"""));
        report("an identifier that is not text", List.of(), log(rules, """
                {"ruleId":42,"ruleIndex":0}"""));
        report("an identifier with a control character", List.of(), log(rules, "{\"ruleId\":\"a\\u0007b\"}"));
        report("an identifier at the bound", List.of(), log(rules, "{\"ruleId\":\"" + "r".repeat(1000) + "\"}"));
        report("an identifier past the bound", List.of(), log(rules, "{\"ruleId\":\"" + "r".repeat(1001) + "\"}"));

        // What is not a finding: the tool saying there is nothing, or a decision already taken where it ran.
        report("kinds and suppressions", List.of(), log(rules, """
                {"ruleId":"A","kind":"pass"}""", """
                {"ruleId":"B","kind":"notApplicable"}""", """
                {"ruleId":"C","kind":"review"}""", """
                {"ruleId":"D","kind":"open"}""", """
                {"ruleId":"E","kind":"informational"}""", """
                {"ruleId":"F","suppressions":[{"kind":"inSource"}]}""", """
                {"ruleId":"G","suppressions":[{"status":"accepted"}]}""", """
                {"ruleId":"H","suppressions":[{"status":"rejected"},{"status":"underReview"}]}""", """
                {"ruleId":"I","suppressions":[]}"""));

        // The place: the first location's file, normalised, and its first line.
        report("locations", List.of("/repo/source"), log(rules, """
                {"ruleId":"A","locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/a.py"},"region":{"startLine":3}}}]}""", """
                {"ruleId":"A","locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///repo/source/src/a.py"},"region":{"startLine":0}}}]}""", """
                {"ruleId":"A","locations":[{"physicalLocation":{"artifactLocation":{"uri":"src%2Fa%20b.py"},"region":{"startLine":"7"}}},
                                           {"physicalLocation":{"artifactLocation":{"uri":"second.py"}}}]}""", """
                {"ruleId":"A","locations":[{"physicalLocation":{"artifactLocation":{"uri":".\\\\src\\\\a.py"},"region":{"startLine":2.0}}}]}""", """
                {"ruleId":"A","locations":[]}""", """
                {"ruleId":"A","locations":[{"logicalLocations":[{"name":"f"}]}]}"""));
        report("a location outside the tree is refused", List.of("/repo/source"), log(rules, """
                {"ruleId":"A","locations":[{"physicalLocation":{"artifactLocation":{"uri":"../../etc/passwd"}}}]}"""));

        // The severity: a score first, the result's before the rule's; then the level; `warning` by default.
        report("severities", List.of(), log(rules, """
                {"ruleId":"A","level":"error"}""", """
                {"ruleId":"A","level":"ERROR"}""", """
                {"ruleId":"A","level":"note"}""", """
                {"ruleId":"A","level":"none"}""", """
                {"ruleId":"A","level":"warning"}""", """
                {"ruleId":"A","level":"unheard-of"}""", """
                {"ruleId":"A"}""", """
                {"ruleId":"A","level":"note","properties":{"security-severity":"9.0"}}""", """
                {"ruleId":"A","properties":{"security-severity":8.9}}""", """
                {"ruleId":"A","properties":{"security-severity":" 4.0 "}}""", """
                {"ruleId":"A","properties":{"security-severity":"0"}}""", """
                {"ruleId":"A","level":"error","properties":{"security-severity":"11"}}""", """
                {"ruleId":"A","level":"error","properties":{"security-severity":"high"}}""", """
                {"ruleIndex":1,"level":"note"}""", """
                {"ruleIndex":0}"""));

        // The run: its tool, its version, whether it finished, and whether it computed results at all.
        report("runs", List.of(), """
                {"version":"2.1.0","runs":[
                  {"tool":{"driver":{"name":"  Tool One ","version":"1.0","semanticVersion":"1.0.0"}},"results":[]},
                  {"tool":{"driver":{"name":"tool-two","version":"2"}},"invocations":[{"executionSuccessful":true},{"executionSuccessful":false}],
                   "results":[{"ruleId":"A"}]},
                  {"tool":{"driver":{"name":"tool-three"}}},
                  {"tool":{"driver":{"name":"tool-four"}},"results":null}]}""");
        report("a run that names no tool", List.of(), """
                {"version":"2.1.0","runs":[{"tool":{"driver":{"name":" "}},"results":[]}]}""");
        report("another version", List.of(), """
                {"version":"2.0.0","runs":[]}""");
        report("content after the document", List.of(), """
                {"version":"2.1.0","runs":[]} {}""");
        report("results that are not a list", List.of(), """
                {"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":{}}]}""");
    }

    private static String log(String rules, String... results) {
        return "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"acme\"," + rules + "}},\"results\":["
                + String.join(",", results) + "]}]}";
    }

    private static void report(String id, List<String> roots, String document) throws Exception {
        Map<String, Object> line = new LinkedHashMap<>();
        line.put("id", id);
        line.put("document", document);
        line.put("roots", roots);
        try {
            SarifReport read = SarifReport.read(document.getBytes(StandardCharsets.UTF_8), 1_000_000, roots);
            List<Map<String, Object>> runs = new ArrayList<>();
            for (SarifReport.Run run : read.runs()) {
                Map<String, Object> one = new LinkedHashMap<>();
                one.put("toolName", run.toolName());
                one.put("toolVersion", run.toolVersion());
                one.put("successful", run.successful());
                if (run.results().isEmpty()) {
                    one.put("results", null);
                } else {
                    List<Map<String, Object>> results = new ArrayList<>();
                    for (SarifFinding finding : run.results().get()) {
                        Map<String, Object> result = new LinkedHashMap<>();
                        result.put("ruleId", finding.ruleId());
                        result.put("severity", finding.severity().wireName());
                        result.put("file", finding.file());
                        result.put("line", finding.line());
                        result.put("message", finding.message());
                        results.add(result);
                    }
                    one.put("results", results);
                }
                runs.add(one);
            }
            line.put("runs", runs);
            line.put("refused", null);
        } catch (InvalidSarifException refused) {
            line.put("runs", null);
            line.put("refused", refused.getMessage());
        }
        out.println(LINES.writeValueAsString(line));
    }
}
