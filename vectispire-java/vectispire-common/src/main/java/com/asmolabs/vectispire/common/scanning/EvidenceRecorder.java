package com.asmolabs.vectispire.common.scanning;

import com.asmolabs.vectispire.common.domain.crypto.Digests;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * One scan's evidence, recorded around every scanner run (decision 0049 §1).
 *
 * <p><b>An executor in front of the scan's executor</b>, made for one scan and handed to its scanners: it sees
 * every run they start — the request, the clock around it, the result or the failure — without a scanner having
 * to report anything, and a scanner added later is recorded by naming its tool in its label ({@link
 * EvidenceTool#ofLabel}). The plugins, the signature check and the matcher's database download are started on
 * the executor behind it, and leave no record.
 *
 * <p><b>It never fails a scan.</b> Recording is bookkeeping beside the analysis: whatever goes wrong here leaves
 * the record with a reason, and the scanner's result or failure goes on exactly as it would have.
 *
 * <p>Not thread-safe, and needs not be: one scan's steps run one after the other.
 */
public final class EvidenceRecorder implements ContainerExecutor {

    private static final Logger log = LoggerFactory.getLogger(EvidenceRecorder.class);

    /** What the versions and the database are read from at the top of each tool's report. */
    private static final Set<String> TOP_LEVEL = Set.of("descriptor", "version");

    private final ContainerExecutor delegate;
    private final Clock clock;
    private final Map<EvidenceTool, ObjectNode> details = new EnumMap<>(EvidenceTool.class);
    private final List<Run> runs = new ArrayList<>();
    private Optional<String> scannedCommit = Optional.empty();
    private Optional<String> imageDigest = Optional.empty();

    public EvidenceRecorder(ContainerExecutor delegate, Clock clock) {
        this.delegate = delegate;
        this.clock = clock;
    }

    /** One run as it is being recorded; its output may arrive after it — Gitleaks writes a file. */
    private static final class Run {
        final EvidenceTool tool;
        final String imageRef;
        final Instant startedAt;
        Instant endedAt;
        Optional<Integer> exitCode = Optional.empty();
        Optional<String> imageDigest = Optional.empty();
        Optional<String> toolVersion = Optional.empty();
        final ObjectNode details = JsonNodeFactory.instance.objectNode();
        EvidenceRaw.Kept raw;

        Run(EvidenceTool tool, String imageRef, Instant startedAt) {
            this.tool = tool;
            this.imageRef = imageRef;
            this.startedAt = startedAt;
        }

        ScanEvidence.ToolRun toRecord() {
            return new ScanEvidence.ToolRun(tool.wireName(), imageRef, imageDigest, toolVersion, startedAt, endedAt,
                    exitCode, details, raw.gzip(), raw.sha256(), raw.bytes(), raw.absentReason());
        }
    }

    // ------------------------------------------------------------------ what the scan tells it

    /** The commit the clone checked out — empty when it could not say. */
    public void scannedCommit(Optional<String> commit) {
        this.scannedCommit = commit == null ? Optional.empty() : commit;
    }

    /**
     * A detail of what {@code tool}'s next run depends on, known before it starts — the configuration placed for
     * it. Kept only if the tool runs: a step that did not run has no record (decision 0007).
     */
    public void detail(EvidenceTool tool, String name, String value) {
        if (value != null) {
            details.computeIfAbsent(tool, ignored -> JsonNodeFactory.instance.objectNode()).put(name, value);
        }
    }

    /** {@link #detail}, as a number. */
    public void detail(EvidenceTool tool, String name, long value) {
        details.computeIfAbsent(tool, ignored -> JsonNodeFactory.instance.objectNode()).put(name, value);
    }

    /**
     * The report Gitleaks wrote, as read back — the one tool whose output is a file rather than its standard
     * output. Redacted here, before anything else holds it ({@link EvidenceRedaction#gitleaks}); attached to its
     * last run.
     */
    public void gitleaksReport(String content) {
        lastRunOf(EvidenceTool.GITLEAKS).ifPresent(run -> keep(run, content));
    }

    /**
     * The evidence recorded so far — the scan's, once its steps are done. Gitleaks' run without a report read
     * back says so rather than claiming an output it never had.
     */
    public ScanEvidence evidence() {
        List<ScanEvidence.ToolRun> records = new ArrayList<>(runs.size());
        for (Run run : runs) {
            if (run.raw == null) {
                run.raw = EvidenceRaw.Kept.absent(run.exitCode.isEmpty()
                        ? "The run did not complete; no output was read."
                        : "No report was read back from the run.");
            }
            records.add(run.toRecord());
        }
        return new ScanEvidence(scannedCommit, imageDigest, records);
    }

    // ------------------------------------------------------------------ the executor

    @Override
    public ContainerRunner.ContainerResult run(ContainerRun request) {
        Optional<EvidenceTool> tool = EvidenceTool.ofLabel(request.label());
        if (tool.isEmpty()) {
            return delegate.run(request);
        }
        Run run = new Run(tool.get(), request.image(), clock.instant());
        ObjectNode before = details.remove(tool.get());
        if (before != null) {
            run.details.setAll(before);
        }
        runs.add(run);
        ContainerRunner.ContainerResult result;
        try {
            result = delegate.run(request);
        } catch (RuntimeException failed) {
            // Stopped before it exited — a timeout, a kill, an image that could not be fetched: the record keeps
            // when, and that it has no exit code; the failure is the step's to report, unchanged.
            run.endedAt = clock.instant();
            throw failed;
        }
        run.endedAt = clock.instant();
        try {
            describe(run, request, result);
        } catch (RuntimeException unrecorded) {
            // Never the scan's failure. The message is not kept: it may quote the output.
            log.warn("The evidence of a {} run could not be recorded ({}).", tool.get().wireName(),
                    unrecorded.getClass().getSimpleName());
            run.raw = EvidenceRaw.Kept.absent("The run's evidence could not be processed.");
        }
        return result;
    }

    private void describe(Run run, ContainerRun request, ContainerRunner.ContainerResult result) {
        run.exitCode = Optional.of(result.exitCode());
        run.imageDigest = result.image().flatMap(ContainerRunner.ResolvedImage::digest);
        Map<String, JsonNode> top = run.tool == EvidenceTool.SYFT || run.tool == EvidenceTool.GRYPE
                || run.tool == EvidenceTool.SEMGREP
                ? EvidenceRaw.topLevel(result.stdout(), TOP_LEVEL)
                : Map.of();
        JsonNode descriptor = top.getOrDefault("descriptor", JsonNodeFactory.instance.missingNode());
        Optional<String> printed = switch (run.tool) {
            case SYFT, GRYPE -> text(descriptor.path("version"));
            case SEMGREP -> text(top.getOrDefault("version", JsonNodeFactory.instance.missingNode()));
            case CHECKOV -> EvidenceRaw.readTree(result.stdout()).flatMap(EvidenceRecorder::checkovVersion);
            case GITLEAKS -> Optional.empty();
        };
        run.toolVersion = printed.or(() -> result.image().flatMap(ContainerRunner.ResolvedImage::labelVersion));
        if (run.tool == EvidenceTool.GRYPE) {
            // The database as the matcher itself describes it — built, schema and checksum, whatever shape its
            // version writes — and the generation this executor mounted, which names it on the host.
            JsonNode database = descriptor.path("db");
            if (!database.isMissingNode() && !database.isNull()) {
                run.details.set("database", database);
            }
            request.mounts().stream()
                    .filter(mount -> ContainerRunner.DATABASE_CACHE_MOUNT.equals(mount.target()))
                    .map(mount -> Path.of(mount.source()).getFileName())
                    .filter(name -> name != null)
                    .findFirst()
                    .ifPresent(generation -> run.details.put("databaseGeneration", generation.toString()));
        }
        if (run.tool != EvidenceTool.GITLEAKS) {
            keep(run, result.stdout());
        }
    }

    private static void keep(Run run, String output) {
        try {
            EvidenceRaw.Kept kept = EvidenceRaw.keep(run.tool, output);
            run.raw = kept;
            if (!kept.removed().isEmpty()) {
                run.details.set("redactedFields", JsonNodeFactory.instance.arrayNode().addAll(
                        kept.removed().stream().map(JsonNodeFactory.instance::textNode).toList()));
            }
        } catch (RuntimeException unprocessed) {
            run.raw = EvidenceRaw.Kept.absent("The run's output could not be processed.");
        }
    }

    /** Checkov's version: in each report's summary, or at the top of the bare summary it prints for nothing. */
    private static Optional<String> checkovVersion(JsonNode report) {
        JsonNode first = report.isArray() ? report.path(0) : report;
        return text(first.path("summary").path("checkov_version")).or(() -> text(first.path("checkov_version")));
    }

    private static Optional<String> text(JsonNode node) {
        return node.isTextual() && !node.asText().isBlank() ? Optional.of(node.asText()) : Optional.empty();
    }

    private Optional<Run> lastRunOf(EvidenceTool tool) {
        for (int index = runs.size() - 1; index >= 0; index--) {
            if (runs.get(index).tool == tool) {
                return Optional.of(runs.get(index));
            }
        }
        return Optional.empty();
    }

    @Override
    public Optional<String> exportImage(String reference, String platform, Path destination) {
        Optional<String> digest = delegate.exportImage(reference, platform, destination);
        imageDigest = digest == null ? Optional.empty() : digest;
        return imageDigest;
    }

    @Override
    public long outputBytes() {
        return delegate.outputBytes();
    }

    @Override
    public Duration scannerTimeout() {
        return delegate.scannerTimeout();
    }

    @Override
    public boolean isAvailable() {
        return delegate.isAvailable();
    }

    @Override
    public Optional<String> whyUnavailable() {
        return delegate.whyUnavailable();
    }

    @Override
    public boolean exportsImages() {
        return delegate.exportsImages();
    }

    @Override
    public ContainerRunner.RegistryAccess registryAccessFor(String reference) {
        return delegate.registryAccessFor(reference);
    }

    // ------------------------------------------------------------------ digests of what was placed

    /**
     * SHA-256 of a directory tree as placed: for each regular file, in the order of its path relative to {@code
     * root} with {@code /} separators, the line {@code <path>\0<sha256 of its content>\n}; then the digest of those
     * lines. Links are not followed — the placement copies files, and a link would be something else's content.
     *
     * <p>A rule set's identity as the analyser read it, which the task's own {@code rulesHash} cannot be: it names
     * the uploaded set, not the bundled rules beside it nor what the operator's directory held that day.
     *
     * @return empty when there is no such directory
     */
    public static Optional<TreeDigest> treeDigest(Path root) {
        if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)) {
            return Optional.empty();
        }
        try (Stream<Path> walk = Files.walk(root)) {
            List<Path> files = walk.filter(path -> Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
                    .sorted((a, b) -> relative(root, a).compareTo(relative(root, b)))
                    .toList();
            StringBuilder lines = new StringBuilder();
            for (Path file : files) {
                lines.append(relative(root, file)).append('\0').append(Digests.sha256Hex(Files.readAllBytes(file)))
                        .append('\n');
            }
            return Optional.of(new TreeDigest(Digests.sha256Hex(lines.toString().getBytes(StandardCharsets.UTF_8)),
                    files.size()));
        } catch (IOException unreadable) {
            throw new UncheckedIOException("The placed rules could not be read for their digest.", unreadable);
        }
    }

    /** A tree's digest, and how many files went into it. */
    public record TreeDigest(String sha256, int files) {}

    /** SHA-256 of one regular file's content, or empty when there is none. */
    public static Optional<String> fileDigest(Path file) {
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            return Optional.empty();
        }
        try {
            return Optional.of(Digests.sha256Hex(Files.readAllBytes(file)));
        } catch (IOException unreadable) {
            return Optional.empty();
        }
    }

    private static String relative(Path root, Path file) {
        return root.relativize(file).toString().replace(java.io.File.separatorChar, '/');
    }
}
