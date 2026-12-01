package com.asmolabs.vectispire.common.scanning;

import com.asmolabs.vectispire.common.domain.crypto.Digests;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.zip.GZIPOutputStream;

/**
 * A scanner's output made into what a record keeps of it (decision 0049 §2): redacted where it has to be,
 * digested, compressed, and kept whole or not at all.
 */
public final class EvidenceRaw {

    /**
     * The most a tool's output may weigh once compressed and still be kept: 16 MiB.
     *
     * <p><b>Past it, nothing is kept but its digest and size — never the first 16 MiB.</b> Half a JSON document is
     * not evidence of anything, and reads as if it were.
     */
    public static final long CAP_BYTES = 16L * 1024 * 1024;

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final ObjectReader READER = MAPPER.reader().with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private EvidenceRaw() {}

    /**
     * What is kept of one output.
     *
     * @param gzip the output as kept, compressed — present exactly when {@code absentReason} is not
     * @param sha256 SHA-256 of the output as kept (redacted, uncompressed), hex; absent when nothing was read
     * @param bytes its size as kept, uncompressed
     * @param removed what the redaction took out, for the record's details
     */
    public record Kept(Optional<byte[]> gzip, Optional<String> sha256, Optional<Long> bytes,
            Optional<String> absentReason, SortedSet<String> removed) {

        static Kept absent(String reason) {
            return new Kept(Optional.empty(), Optional.empty(), Optional.empty(), Optional.of(reason), new TreeSet<>());
        }
    }

    /** What {@code tool} printed, as its record keeps it — see {@link #keep(EvidenceTool, String, long)}. */
    public static Kept keep(EvidenceTool tool, String output) {
        return keep(tool, output, CAP_BYTES);
    }

    /**
     * What {@code tool} printed, as its record keeps it.
     *
     * <p>The matcher's report is kept as printed: it describes packages and advisories, nothing of the tree's
     * text. The others are parsed, redacted ({@link EvidenceRedaction}) and written again — no longer byte for
     * byte what the tool printed, which the record's details say by listing what was removed — and an output
     * the redaction cannot read is not kept at all, since what cannot be redacted cannot leave the executor.
     *
     * @param cap the compressed size past which nothing is kept but the digest; {@link #CAP_BYTES} but in tests
     */
    static Kept keep(EvidenceTool tool, String output, long cap) {
        if (!tool.keepsRaw()) {
            return Kept.absent("Kept as the scan's SBOM, not stored twice.");
        }
        if (output == null || output.isBlank()) {
            return Kept.absent("The tool wrote no output.");
        }
        byte[] kept;
        SortedSet<String> removed = new TreeSet<>();
        if (tool == EvidenceTool.GRYPE) {
            kept = output.getBytes(StandardCharsets.UTF_8);
        } else {
            Optional<EvidenceRedaction.Redacted> redacted = readTree(output).flatMap(document -> switch (tool) {
                case GITLEAKS -> EvidenceRedaction.gitleaks(document);
                case SEMGREP -> EvidenceRedaction.semgrep(document);
                case CHECKOV -> EvidenceRedaction.checkov(document);
                case SYFT, GRYPE -> Optional.empty();
            });
            if (redacted.isEmpty()) {
                return Kept.absent("The output is not a report the redaction can read; it is not kept, since what "
                        + "cannot be redacted does not leave the executor.");
            }
            kept = write(redacted.get().document());
            removed.addAll(redacted.get().removed());
        }
        String sha256 = Digests.sha256Hex(kept);
        byte[] gzip = gzip(kept);
        if (gzip.length > cap) {
            return new Kept(Optional.empty(), Optional.of(sha256), Optional.of((long) kept.length),
                    Optional.of("Compressed to " + gzip.length + " bytes, over the " + cap + " a tool's output is kept "
                            + "to; not stored, never cut short. Its SHA-256 and size are those of the whole output."),
                    removed);
        }
        return new Kept(Optional.of(gzip), Optional.of(sha256), Optional.of((long) kept.length), Optional.empty(), removed);
    }

    /** The document, or empty for text that is not one JSON value — trailing content included. */
    static Optional<JsonNode> readTree(String text) {
        try {
            return Optional.ofNullable(READER.readTree(text));
        } catch (IOException notJson) {
            return Optional.empty();
        }
    }

    /**
     * The named top-level fields of a JSON object, read without building the rest of it — empty for text that
     * is not an object, or that breaks before the fields are reached.
     *
     * <p>For the version and the database a tool states at the top of its report: the cataloguer's report is the
     * SBOM, routinely tens of megabytes, which the scanner has already read once.
     */
    static Map<String, JsonNode> topLevel(String text, Set<String> names) {
        Map<String, JsonNode> found = new LinkedHashMap<>();
        if (text == null) {
            return found;
        }
        try (JsonParser parser = MAPPER.getFactory().createParser(text)) {
            if (parser.nextToken() != JsonToken.START_OBJECT) {
                return found;
            }
            while (parser.nextToken() == JsonToken.FIELD_NAME && found.size() < names.size()) {
                String name = parser.currentName();
                parser.nextToken();
                if (names.contains(name)) {
                    found.put(name, MAPPER.readTree(parser));
                } else {
                    parser.skipChildren();
                }
            }
        } catch (IOException | RuntimeException unreadable) {
            return found;
        }
        return found;
    }

    private static byte[] write(JsonNode document) {
        try {
            return MAPPER.writeValueAsBytes(document);
        } catch (IOException impossible) {
            throw new UncheckedIOException("A JSON tree could not be written in memory.", impossible);
        }
    }

    /** What a kept output decompressed to: its SHA-256, hex, and its size. */
    public record Inflated(String sha256, long bytes) {}

    /**
     * Decompresses a kept output into {@code sink}, digesting it on the way — for the control plane, which checks
     * what an executor sent against the digest it declared, and writes it into a bundle, without ever holding it
     * whole.
     *
     * <p><b>Bounded</b>: a compressed output of 16 MiB may stand for gigabytes, and the executor that sent it is
     * not trusted to have meant what it declared. Past {@code ceiling} bytes the reading stops and fails.
     *
     * @throws IOException for bytes that are not gzip, or that decompress past {@code ceiling}
     */
    public static Inflated inflate(byte[] gzip, long ceiling, java.io.OutputStream sink) throws IOException {
        org.bouncycastle.crypto.digests.SHA256Digest digest = new org.bouncycastle.crypto.digests.SHA256Digest();
        long total = 0;
        try (java.util.zip.GZIPInputStream in = new java.util.zip.GZIPInputStream(new java.io.ByteArrayInputStream(gzip))) {
            byte[] buffer = new byte[64 * 1024];
            for (int read = in.read(buffer); read >= 0; read = in.read(buffer)) {
                total += read;
                if (total > ceiling) {
                    throw new IOException("The output decompresses past " + ceiling + " bytes.");
                }
                digest.update(buffer, 0, read);
                sink.write(buffer, 0, read);
            }
        }
        byte[] out = new byte[digest.getDigestSize()];
        digest.doFinal(out, 0);
        return new Inflated(org.bouncycastle.util.encoders.Hex.toHexString(out), total);
    }

    static byte[] gzip(byte[] content) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(Math.max(64, content.length / 8));
        try (GZIPOutputStream out = new GZIPOutputStream(bytes)) {
            out.write(content);
        } catch (IOException impossible) {
            throw new UncheckedIOException("An output could not be compressed in memory.", impossible);
        }
        return bytes.toByteArray();
    }
}
