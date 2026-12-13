// Golden values for what the agent reports of a scan: **Java's own scanner classes**, compiled from
// vectispire-common's sources — not copies — run on the fixtures under
// crates/vectispire-scanning/tests/fixtures/, each outcome written as the Java agent writes it in its result body.
//
//   - scanner outputs (tests/fixtures/scanners/): the real output of the pinned syft, grype, gitleaks, checkov and
//     semgrep on a fixture workspace (gitleaks' secret redacted), and hand-written edge cases — read through
//     ContainerRunner.parseJson, then DependencyScanner.catalogue/findings, SecretsScanner.read,
//     IacScanner.findings, SastScanner.mostlyFailed/findings/diagnosis, exactly as each scanner chains them;
//   - ApiDiscoveryScanner.scan, ProjectManifest.read and LanguageCensus.of on tests/fixtures/tree and
//     tests/fixtures/manifests.
//
// Each case prints `== <name>` then one line: the result body (ScanArtifacts.builder()…build(Duration.ZERO), written
// by the agent's mapper — JsonMapper, Jdk8Module, JavaTimeModule, WRITE_DATES_AS_TIMESTAMPS off), `ABSENT` for an
// Optional.empty(), or `FAILED: <message>` for a ScannerFailureException. The API inventory's endpoints are sorted
// by file, line, method and path, and its contracts by path, on both sides: their order is the directory listing's,
// which differs between file systems for Java as for Rust; the merge of duplicates is first-seen within one file.
//
// The package-private parsers are reached by reflection (the classpath is unnamed-module, so setAccessible works).
//
// Build and run (Maven Central jars: jackson-core/databind 2.22.4, jackson-annotations 2.22, jackson-datatype-jdk8
// and -jsr310 2.22.4, docker-java-api/-core/-transport/-transport-httpclient5 3.7.1, httpclient5 5.5, httpcore5
// 5.3.4, slf4j-api 2.0.17, guava 33.8.0-jre, commons-io 2.18.0, commons-lang3 3.17.0 — what ContainerRunner's
// imports need to compile; nothing of them runs):
//   J=vectispire-java/vectispire-common/src/main/java
//   javac -proc:none -d $OUT -cp "$JARS/*" -sourcepath $J vectispire-rust/parity/Scanners.java
//   java -cp "$OUT:$JARS/*" Scanners vectispire-rust/crates/vectispire-scanning/tests/fixtures \
//       > vectispire-rust/crates/vectispire-scanning/tests/fixtures/scanners.jvm.txt
// Java 1.0's record ends with `evidence` (V105, decision 0049), which none of these cases sets: the bodies were
// written before it and carry its `"evidence":null` as the 1.0 mapper writes it (parity/AgentWire.java proves the
// member's form against Jackson), rather than rebuilding this classpath for one constant member.
import com.asmolabs.vectispire.common.domain.apis.ApiContract;
import com.asmolabs.vectispire.common.domain.apis.ApiEndpoint;
import com.asmolabs.vectispire.common.scanning.ContainerRunner;
import com.asmolabs.vectispire.common.scanning.LanguageCensus;
import com.asmolabs.vectispire.common.scanning.ProjectManifest;
import com.asmolabs.vectispire.common.scanning.ScanArtifacts;
import com.asmolabs.vectispire.common.scanning.scanners.ApiDiscoveryScanner;
import com.asmolabs.vectispire.common.scanning.scanners.DependencyScanner;
import com.asmolabs.vectispire.common.scanning.scanners.IacScanner;
import com.asmolabs.vectispire.common.scanning.scanners.SastScanner;
import com.asmolabs.vectispire.common.scanning.scanners.SecretsScanner;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.datatype.jdk8.Jdk8Module;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Consumer;
import java.util.stream.Stream;

public class Scanners {

    static final ObjectMapper AGENT = JsonMapper.builder()
            .addModule(new Jdk8Module())
            .addModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
            .build();

    interface Outcome {
        Object get() throws Exception;
    }

    static Path fixtures;

    public static void main(String[] args) throws Exception {
        fixtures = Path.of(args[0]);
        Path scanners = fixtures.resolve("scanners");
        List<String> names;
        try (Stream<Path> files = Files.list(scanners)) {
            names = files.map(p -> p.getFileName().toString()).sorted().toList();
        }
        for (String name : names) {
            String content = Files.readString(scanners.resolve(name), StandardCharsets.UTF_8);
            String tool = name.substring(0, name.indexOf(name.contains("-") ? '-' : '.'));
            switch (tool) {
                case "syft" -> syft(name, content);
                case "grype" -> grype(name, content);
                case "gitleaks" -> gitleaks(name, content);
                case "checkov" -> {
                    checkov(name, content, "");
                    checkov(name + "@infra", content, "infra");
                }
                case "semgrep" -> {
                    semgrep(name, content, "");
                    semgrep(name + "@infra", content, "infra");
                    diagnosis(name, content);
                }
                default -> throw new IllegalStateException("no tool for " + name);
            }
        }
        discovery();
        try (Stream<Path> dirs = Files.list(fixtures.resolve("manifests"))) {
            for (Path dir : dirs.sorted().toList()) {
                print("manifest:" + dir.getFileName(), () -> {
                    Optional<ProjectManifest.Project> project = ProjectManifest.read(dir);
                    return project.isEmpty() ? null : body(b -> b.project(project.get()));
                });
            }
        }
        LanguageCensus.Census census = LanguageCensus.of(fixtures.resolve("tree"), Set.of());
        TreeSet<String> found = new TreeSet<>();
        census.found().forEach(language -> found.add(language.wireName()));
        System.out.println("== census:tree");
        System.out.println(String.join(",", found) + " complete=" + census.complete());
    }

    static String body(Consumer<ScanArtifacts.Builder> fill) throws Exception {
        ScanArtifacts.Builder builder = ScanArtifacts.builder();
        fill.accept(builder);
        return AGENT.writeValueAsString(builder.build(Duration.ZERO));
    }

    static void print(String name, Outcome outcome) {
        System.out.println("== " + name);
        try {
            Object value = outcome.get();
            System.out.println(value == null ? "ABSENT" : value);
        } catch (InvocationTargetException thrown) {
            System.out.println("FAILED: " + thrown.getCause().getMessage());
        } catch (Exception thrown) {
            System.out.println("FAILED: " + thrown.getMessage());
        }
    }

    static Method method(Class<?> owner, String name, Class<?>... parameters) throws Exception {
        Method method = owner.getDeclaredMethod(name, parameters);
        method.setAccessible(true);
        return method;
    }

    static Optional<JsonNode> parsed(String stdout) {
        return ContainerRunner.parseJson(new ContainerRunner.ContainerResult(stdout, "", 0), "t", List.of(0));
    }

    @SuppressWarnings("unchecked")
    static void syft(String name, String content) {
        print(name, () -> {
            Optional<JsonNode> catalogue = (Optional<JsonNode>) method(DependencyScanner.class, "catalogue",
                    Optional.class, String.class).invoke(null, parsed(content), "syft (directory SBOM)");
            return catalogue.isEmpty() ? null : body(b -> b.sbom(catalogue.get()));
        });
    }

    @SuppressWarnings("unchecked")
    static void grype(String name, String content) {
        print(name, () -> {
            Optional<JsonNode> payload = parsed(content);
            if (payload.isEmpty()) {
                return null;
            }
            List<DependencyScanner.DependencyFinding> findings = (List<DependencyScanner.DependencyFinding>)
                    method(DependencyScanner.class, "findings", JsonNode.class).invoke(null, payload.get());
            return body(b -> b.dependencies(findings));
        });
    }

    @SuppressWarnings("unchecked")
    static void gitleaks(String name, String content) {
        print(name, () -> {
            Optional<List<SecretsScanner.SecretFinding>> read = (Optional<List<SecretsScanner.SecretFinding>>)
                    method(SecretsScanner.class, "read", String.class).invoke(null, content);
            return read.isEmpty() ? null : body(b -> b.secrets(read.get()));
        });
    }

    @SuppressWarnings("unchecked")
    static void checkov(String name, String content, String subPath) {
        print("checkov:" + name, () -> {
            Optional<JsonNode> payload = parsed(content);
            if (payload.isEmpty()) {
                return null;
            }
            Optional<List<IacScanner.IacFinding>> findings = (Optional<List<IacScanner.IacFinding>>)
                    method(IacScanner.class, "findings", JsonNode.class, String.class).invoke(null, payload.get(), subPath);
            return findings.isEmpty() ? null : body(b -> b.iac(findings.get()));
        });
    }

    @SuppressWarnings("unchecked")
    static void semgrep(String name, String content, String subPath) {
        print("semgrep:" + name, () -> {
            Optional<JsonNode> payload = parsed(content);
            if (payload.isEmpty() || (boolean) method(SastScanner.class, "mostlyFailed", JsonNode.class).invoke(null, payload.get())) {
                return null;
            }
            List<SastScanner.SastFinding> findings = (List<SastScanner.SastFinding>)
                    method(SastScanner.class, "findings", JsonNode.class, String.class).invoke(null, payload.get(), subPath);
            return body(b -> b.sast(findings));
        });
    }

    static void diagnosis(String name, String content) {
        print("diagnosis:" + name, () -> method(SastScanner.class, "diagnosis", ContainerRunner.ContainerResult.class)
                .invoke(null, new ContainerRunner.ContainerResult(content, " boom ", 7)));
    }

    static void discovery() {
        print("discovery:tree", () -> {
            ApiDiscoveryScanner.Result result = ApiDiscoveryScanner.scan(fixtures.resolve("tree"));
            List<ApiEndpoint> endpoints = new ArrayList<>(result.endpoints());
            endpoints.sort(Comparator.comparing(ApiEndpoint::filePath)
                    .thenComparing(ApiEndpoint::lineNumber)
                    .thenComparing(ApiEndpoint::method)
                    .thenComparing(ApiEndpoint::path));
            List<ApiContract> contracts = new ArrayList<>(result.contracts());
            contracts.sort(Comparator.comparing(ApiContract::contractPath));
            return body(b -> b.apiEndpoints(endpoints).apiContracts(contracts));
        });
    }
}
