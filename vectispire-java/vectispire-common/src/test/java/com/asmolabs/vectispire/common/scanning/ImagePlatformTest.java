package com.asmolabs.vectispire.common.scanning;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * What the save of an image asks for and what the check of its archive answers, case by case
 * ({@code image-platform/cases.json}): a platform asked for and the image's own normalized as containerd
 * normalizes, compared, and the refusal worded; and the tar reader that finds {@code manifest.json} and the
 * configurations, over the archive forms a daemon writes and the damage a save can leave. Each archive is built
 * by {@link TarBuilder}. A case answered wrongly is an architecture scanned that nobody asked for, or an archive
 * passed unchecked.
 */
@DisplayName("an image's platform: asked, found, and refused")
class ImagePlatformTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    static List<JsonNode> cases() throws IOException {
        try (InputStream in = ImagePlatformTest.class.getResourceAsStream("/image-platform/cases.json")) {
            List<JsonNode> cases = new ArrayList<>();
            JSON.readTree(in).forEach(cases::add);
            return cases;
        }
    }

    static List<Arguments> named() throws IOException {
        return cases().stream().map(input -> Arguments.of(input.path("name").asText(), input)).toList();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("named")
    void eachCase(String name, JsonNode input, @TempDir Path directory) throws IOException {
        String reference = input.path("reference").asText();
        String platform = input.path("platform").isNull() ? null : input.path("platform").asText();
        Path file = directory.resolve("image.tar");
        Files.write(file, archive(input));

        String query;
        String refusal;
        try {
            Optional<ImagePlatform.Platform> requested = ImagePlatform.requested(platform);
            query = requested.map(ImagePlatform.Platform::saveQuery).orElse(null);
            refusal = requested.flatMap(asked -> ImagePlatform.refusal(
                            reference, platform, asked, (entry, limit) -> ImageArchive.entry(file, entry, limit)))
                    .orElse(null);
        } catch (IllegalStateException malformed) {
            query = null;
            refusal = malformed.getMessage();
        }

        assertThat(query).as("the save's platform parameter").isEqualTo(text(input.path("query")));
        assertThat(refusal).as("the refusal").isEqualTo(text(input.path("refusal")));
    }

    /** The defect itself: an arm64 image is refused where amd64 was asked, and says so. */
    @Test
    @DisplayName("an arm64 archive where amd64 was asked is refused, not scanned")
    void anotherArchitectureIsRefusedNotScanned() throws IOException {
        JsonNode defect = cases().stream()
                .filter(input -> input.path("name").asText().equals("amd64-asked-arm64-found"))
                .findFirst()
                .orElseThrow();
        assertThat(defect.path("query").asText()).isEqualTo("{\"os\":\"linux\",\"architecture\":\"amd64\"}");
        assertThat(defect.path("refusal").asText())
                .contains("as linux/arm64 where linux/amd64 was asked")
                .contains("another architecture is not scanned");
    }

    private static String text(JsonNode node) {
        return node.isNull() || node.isMissingNode() ? null : node.asText();
    }

    static byte[] archive(JsonNode input) {
        TarBuilder tar = new TarBuilder();
        for (JsonNode entry : input.path("entries")) {
            String type = entry.path("type").asText("0");
            tar.add(entry.path("name").asText(),
                    entry.path("text").asText().getBytes(StandardCharsets.UTF_8),
                    TarBuilder.Form.of(entry.path("form").isMissingNode() ? null : entry.path("form").asText()),
                    type.equals("NUL") ? 0 : (byte) type.charAt(0));
        }
        return switch (input.path("damage").asText("")) {
            case "" -> tar.build();
            case "no-end" -> tar.withoutEnd();
            case "checksum" -> {
                byte[] bytes = tar.build();
                bytes[0] ^= 0x01;
                yield bytes;
            }
            case "truncate" -> Arrays.copyOf(tar.build(), 512 + 100);
            case "empty" -> new byte[0];
            case "garbage" -> "this is not a tar archive\n".repeat(30).getBytes(StandardCharsets.US_ASCII);
            default -> throw new IllegalArgumentException("unknown damage " + input.path("damage"));
        };
    }
}
