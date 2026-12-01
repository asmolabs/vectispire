package com.asmolabs.vectispire.common.scanning;

import static org.assertj.core.api.Assertions.assertThat;

import com.asmolabs.vectispire.common.domain.crypto.Digests;
import com.asmolabs.vectispire.common.domain.rules.RuleSet;
import com.asmolabs.vectispire.common.domain.targets.ImageReference;
import com.asmolabs.vectispire.common.scanning.scanners.ScannerImages;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A scan's evidence, as the executor records it around each scanner run (decision 0049 §1): through the real
 * scanners and {@link ScanRunner}, on an executor that answers each tool as the pinned images do.
 */
@DisplayName("the evidence a scan records")
class EvidenceRecorderTest {

    private static final String CANARY = "ghp_CANARY0123456789abcdefghijklmnopqrstu"; // gitleaks:allow — invented canary
    private static final String DIGEST = "sha256:" + "d".repeat(64);
    private static final String GITLEAKS_CONFIG = "title = \"vectispire\"\n";

    @TempDir
    Path root;

    private Workspace workspace;
    private Path bundled;

    @BeforeEach
    void tree() throws IOException {
        workspace = new Workspace(root.resolve("ws"), root.resolve("ws/source"), root.resolve("ws/rules"));
        Files.createDirectories(workspace.source());
        Files.writeString(workspace.source().resolve("app.py"), "token = 'x'\n");
        bundled = root.resolve("bundled");
        Files.createDirectories(bundled.resolve("gitleaks"));
        Files.createDirectories(bundled.resolve("semgrep"));
        Files.writeString(bundled.resolve("gitleaks/gitleaks.toml"), GITLEAKS_CONFIG);
        Files.writeString(bundled.resolve("semgrep/python.yml"), "rules: []\n");
    }

    @Test
    @DisplayName("records each scanner that ran — image, digest, version, times, exit code, details, redacted output")
    void eachScannerThatRan() throws IOException {
        Fake containers = new Fake(this::answer);
        Clock ticking = Clock.fixed(Instant.parse("2026-12-01T10:00:00Z"), ZoneOffset.UTC);
        ScanRunner runner = new ScanRunner(containers, ScannerImages.PINNED, bundled,
                hash -> List.of(new RuleSet.StoredFile("rule-0001.yaml", "mine.yml", "rules: []\n")),
                new GitClone.HostKeyPolicy.TrustEveryHost(), GitClone.WithoutKey.NONE, ticking);
        var repository = new ScanTask.Target.Repository("https://host/p.git", "main", null, null);
        ScanTask task = new ScanTask(repository, "rules-hash-1", Set.of(ScanTask.Step.SECRETS, ScanTask.Step.IAC,
                ScanTask.Step.SAST));

        ScanArtifacts artifacts = runner.analyse(task, repository, workspace, ticking.instant());

        ScanEvidence evidence = artifacts.evidence().orElseThrow();
        assertThat(evidence.scannedCommit()).as("no clone in this test, so none to report").isEmpty();
        assertThat(evidence.tools()).extracting(ScanEvidence.ToolRun::tool)
                .as("the steps asked for, in their order; the dependency step did not run and has no record")
                .containsExactly("gitleaks", "checkov", "semgrep");

        ScanEvidence.ToolRun gitleaks = evidence.tools().get(0);
        assertThat(gitleaks.imageRef()).isEqualTo(ScannerImages.PINNED.gitleaks());
        assertThat(gitleaks.imageDigest()).contains(DIGEST);
        assertThat(gitleaks.toolVersion()).as("gitleaks prints none: the image's label").contains("8.30.1");
        assertThat(gitleaks.exitCode()).contains(0);
        assertThat(gitleaks.details().path("configSha256").asText()).isEqualTo(Digests.sha256Hex(GITLEAKS_CONFIG));
        assertThat(gitleaks.details().path("redactedFields").toString()).contains("Secret").contains("Match");
        assertThat(inflate(gitleaks)).doesNotContain(CANARY).contains("github-pat");
        assertThat(artifacts.secrets()).as("the findings are read as before").hasValueSatisfying(
                found -> assertThat(found).singleElement().satisfies(finding -> assertThat(finding.rule()).isEqualTo("github-pat")));

        ScanEvidence.ToolRun checkov = evidence.tools().get(1);
        assertThat(checkov.toolVersion()).contains("3.3.9");

        ScanEvidence.ToolRun semgrep = evidence.tools().get(2);
        assertThat(semgrep.toolVersion()).as("its own word before the label's").contains("1.102.0");
        assertThat(semgrep.details().path("rulesHash").asText()).isEqualTo("rules-hash-1");
        assertThat(semgrep.details().path("ruleTreeFiles").asInt()).as("the bundled rule and the uploaded one").isEqualTo(2);
        assertThat(semgrep.details().path("ruleTreeSha256").asText()).isEqualTo(
                EvidenceRecorder.treeDigest(workspace.rules().resolve("semgrep")).orElseThrow().sha256());
        assertThat(inflate(semgrep)).doesNotContain(CANARY).contains("python.secrets.hardcoded-token");
        assertThat(semgrep.rawSha256()).contains(Digests.sha256Hex(inflate(semgrep)));
        assertThat(semgrep.startedAt()).isNotNull();
        assertThat(semgrep.endedAt()).isNotNull();
    }

    @Test
    @DisplayName("a run that failed keeps its record: its exit code and its output, or no exit code when it was stopped")
    void failedRunsKeepTheirRecord() {
        Fake containers = new Fake(request -> {
            String label = request.label();
            if (label.startsWith("semgrep")) {
                return new ContainerRunner.ContainerResult("{\"version\":\"1.102.0\",\"results\":[],\"errors\":"
                        + "[{\"type\":\"InvalidRuleSchemaError\",\"message\":\"bad\"}]}", "", 7);
            }
            if (label.startsWith("checkov")) {
                throw ScannerFailureException.timedOut(label, Duration.ofMinutes(15));
            }
            return answer(request);
        });
        ScanRunner runner = new ScanRunner(containers, ScannerImages.PINNED, bundled, hash -> List.of(),
                new GitClone.HostKeyPolicy.TrustEveryHost(), GitClone.WithoutKey.NONE, Clock.systemUTC());
        var repository = new ScanTask.Target.Repository("https://host/p.git", "main", null, null);

        ScanArtifacts artifacts = runner.analyse(new ScanTask(repository, null, Set.of(ScanTask.Step.IAC,
                ScanTask.Step.SAST)), repository, workspace, Instant.now());

        assertThat(artifacts.sast()).as("the step failed as it always did").isEmpty();
        List<ScanEvidence.ToolRun> tools = artifacts.evidence().orElseThrow().tools();
        ScanEvidence.ToolRun checkov = tools.get(0);
        assertThat(checkov.tool()).isEqualTo("checkov");
        assertThat(checkov.exitCode()).as("stopped before it exited").isEmpty();
        assertThat(checkov.raw()).isEmpty();
        assertThat(checkov.rawAbsentReason()).contains("The run did not complete; no output was read.");
        ScanEvidence.ToolRun semgrep = tools.get(1);
        assertThat(semgrep.exitCode()).contains(7);
        assertThat(semgrep.raw()).as("what it wrote is kept with its failure").isPresent();
        assertThat(semgrep.details().path("rulesHash").isMissingNode()).as("no uploaded set, none named").isTrue();
    }

    @Test
    @DisplayName("the matcher's record names its database, as it describes it and as this executor mounted it")
    void theMatchersDatabase() {
        String report = """
                {"matches": [], "descriptor": {"name": "grype", "version": "0.87.0",
                  "db": {"built": "2026-11-30T00:12:00Z", "schemaVersion": 6, "checksum": "xxh64:0f1e2d"}}}""";
        EvidenceRecorder recorder = new EvidenceRecorder(new Fake(request -> new ContainerRunner.ContainerResult(
                report, "", 0, Optional.empty(), Optional.empty())), Clock.systemUTC());

        recorder.run(ContainerRun.of(ScannerImages.PINNED.grype(), List.of("sbom:/repo/sbom.json"), List.of(
                ContainerRun.Mount.readOnly("/tmp/ws", "/repo"),
                ContainerRun.Mount.readOnly("/var/db/generations/1764547200000-0a1b2c3d", ContainerRunner.DATABASE_CACHE_MOUNT)),
                "grype (SBOM analysis)"));

        ScanEvidence.ToolRun grype = recorder.evidence().tools().getFirst();
        assertThat(grype.toolVersion()).contains("0.87.0");
        assertThat(grype.imageDigest()).as("the runtime said nothing").isEmpty();
        assertThat(grype.details().path("database").path("schemaVersion").asInt()).isEqualTo(6);
        assertThat(grype.details().path("database").path("checksum").asText()).isEqualTo("xxh64:0f1e2d");
        assertThat(grype.details().path("databaseGeneration").asText()).isEqualTo("1764547200000-0a1b2c3d");
    }

    @Test
    @DisplayName("an image scan records the digest the pull resolved, and the cataloguer's version without its output")
    void anImageScan() {
        Fake containers = new Fake(request -> request.label().startsWith("syft")
                ? new ContainerRunner.ContainerResult("{\"artifacts\":[],\"descriptor\":{\"name\":\"syft\",\"version\":\"1.18.1\"}}",
                        "", 0, Optional.empty(), Optional.of(new ContainerRunner.ResolvedImage(Optional.of(DIGEST),
                                Optional.empty())))
                : new ContainerRunner.ContainerResult("", "", 1));
        containers.exported = Optional.of("sha256:" + "e".repeat(64));
        ScanRunner runner = new ScanRunner(containers, ScannerImages.PINNED, bundled, hash -> List.of(),
                PluginProvider.NONE, null, new GitClone.HostKeyPolicy.TrustEveryHost(), GitClone.WithoutKey.NONE,
                Clock.systemUTC(), root.resolve("database"));

        ScanArtifacts artifacts = runner.run(new ScanTask(new ScanTask.Target.Image(
                new ImageReference(null, "nginx", "1.27"), "linux/amd64"), null, Set.of(ScanTask.Step.DEPENDENCIES)));

        ScanEvidence evidence = artifacts.evidence().orElseThrow();
        assertThat(evidence.imageDigest()).contains("sha256:" + "e".repeat(64));
        assertThat(evidence.scannedCommit()).isEmpty();
        assertThat(evidence.tools()).extracting(ScanEvidence.ToolRun::tool)
                .as("the database download is no scanner run of the scan's; the match never started")
                .containsExactly("syft");
        ScanEvidence.ToolRun syft = evidence.tools().getFirst();
        assertThat(syft.toolVersion()).contains("1.18.1");
        assertThat(syft.raw()).as("its output is the scan's SBOM").isEmpty();
        assertThat(syft.rawAbsentReason()).hasValueSatisfying(reason -> assertThat(reason).contains("SBOM"));
    }

    @Test
    @DisplayName("every built-in scanner names its tool first in its label, which is how its runs are found")
    void labelsNameTheirTool() {
        assertThat(EvidenceTool.ofLabel("syft (directory SBOM)")).contains(EvidenceTool.SYFT);
        assertThat(EvidenceTool.ofLabel("syft (SBOM of image nginx:1)")).contains(EvidenceTool.SYFT);
        assertThat(EvidenceTool.ofLabel("grype (image SBOM analysis)")).contains(EvidenceTool.GRYPE);
        assertThat(EvidenceTool.ofLabel("plugin acme-lint")).isEmpty();
        assertThat(EvidenceTool.ofLabel("cosign (signature of acme)")).isEmpty();
        assertThat(EvidenceTool.ofLabel(null)).isEmpty();
    }

    // ------------------------------------------------------------------ the executor

    /** Each tool's answer, as the pinned images give them; gitleaks writes its report where it is told. */
    private ContainerRunner.ContainerResult answer(ContainerRun request) {
        Optional<ContainerRunner.ResolvedImage> image = Optional.of(new ContainerRunner.ResolvedImage(
                Optional.of(DIGEST), Optional.of(request.label().startsWith("gitleaks") ? "8.30.1" : "0.0.0-label")));
        String label = request.label();
        if (label.startsWith("gitleaks")) {
            String report = """
                    [{"RuleID": "github-pat", "Description": "GitHub token", "File": "/repo/source/app.py",
                      "StartLine": 1, "EndLine": 1, "Secret": "%1$s", "Match": "token = '%1$s'",
                      "Line": "token = '%1$s'", "Fingerprint": "app.py:github-pat:1"}]""".formatted(CANARY);
            try {
                Files.writeString(Path.of(request.mounts().getFirst().source()).resolve("vectispire-gitleaks-report.json"),
                        report);
            } catch (IOException unwritable) {
                throw new UncheckedIOException(unwritable);
            }
            return new ContainerRunner.ContainerResult("", "", 0, Optional.empty(), image);
        }
        if (label.startsWith("semgrep")) {
            return new ContainerRunner.ContainerResult("""
                    {"version": "1.102.0", "errors": [], "paths": {"scanned": ["/repo/source/app.py"]},
                     "results": [{"check_id": "python.secrets.hardcoded-token", "path": "/repo/source/app.py",
                       "start": {"line": 1}, "end": {"line": 1},
                       "extra": {"message": "Hard-coded token", "severity": "ERROR", "lines": "token = '%s'"}}]}"""
                    .formatted(CANARY), "", 0, Optional.empty(), image);
        }
        if (label.startsWith("checkov")) {
            return new ContainerRunner.ContainerResult("""
                    {"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0, "resource_count": 0,
                     "checkov_version": "3.3.9"}""", "", 0, Optional.empty(), image);
        }
        return new ContainerRunner.ContainerResult("", "", 0);
    }

    private static String inflate(ScanEvidence.ToolRun run) {
        ByteArrayOutputStream back = new ByteArrayOutputStream();
        try {
            EvidenceRaw.inflate(run.raw().orElseThrow(), Long.MAX_VALUE, back);
        } catch (IOException unreadable) {
            throw new UncheckedIOException(unreadable);
        }
        return back.toString(StandardCharsets.UTF_8);
    }

    /** An executor answering each run with a function, and an image export with a fixed digest. */
    static final class Fake implements ContainerExecutor {

        private final Function<ContainerRun, ContainerRunner.ContainerResult> answers;
        final List<String> labels = new ArrayList<>();
        Optional<String> exported = Optional.empty();

        Fake(Function<ContainerRun, ContainerRunner.ContainerResult> answers) {
            this.answers = answers;
        }

        @Override
        public long outputBytes() {
            return ScannerLimits.DEFAULT_OUTPUT_BYTES;
        }

        @Override
        public Duration scannerTimeout() {
            return Duration.ofMinutes(15);
        }

        @Override
        public Optional<String> whyUnavailable() {
            return Optional.empty();
        }

        @Override
        public Optional<String> exportImage(String reference, String platform, Path destination) {
            return exported;
        }

        @Override
        public ContainerRunner.ContainerResult run(ContainerRun request) {
            labels.add(request.label());
            return answers.apply(request);
        }

        @Override
        public ContainerRunner.RegistryAccess registryAccessFor(String reference) {
            return new ContainerRunner.RegistryAccess(ContainerRunner.registryOf(reference), false);
        }
    }
}
