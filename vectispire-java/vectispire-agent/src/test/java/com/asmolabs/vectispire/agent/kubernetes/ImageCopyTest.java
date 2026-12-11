package com.asmolabs.vectispire.agent.kubernetes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.asmolabs.vectispire.common.scanning.ContainerRun;
import com.asmolabs.vectispire.common.scanning.ImagePlatform;
import com.asmolabs.vectispire.common.scanning.ScannerLimits;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The image copy of decision 0045 §8 without a cluster: the run crane is given, what its end becomes, and the
 * platform check of what it wrote. {@code KubernetesExecutorTest} runs it on k3s; this holds the parts a cluster
 * is not needed to see, on every build.
 */
@DisplayName("the image copy: crane's run, its end, and the archive's platform")
class ImageCopyTest {

    private static final String ALPINE = "alpine@sha256:" + "1".repeat(64);
    private static final Path INTO = Path.of("/w/.image-copy-1/image");
    private static final Path LOGIN = Path.of("/w/.image-copy-1/login");

    @TempDir
    Path directory;

    @Test
    @DisplayName("crane pulls online, for the platform asked, into a bounded writable mount, with the registry's login")
    void theRun() {
        ContainerRun run = ImageCopy.request(ImageCopy.IMAGE, ALPINE, Optional.of("linux/amd64"), INTO, LOGIN);

        assertThat(run.image()).isEqualTo(ImageCopy.IMAGE);
        assertThat(run.label()).isEqualTo("image copy");
        assertThat(run.network()).as("the one step that reaches the registry").isTrue();
        assertThat(run.asRoot()).isFalse();
        assertThat(run.entrypoint()).containsExactly("/ko-app/crane");
        assertThat(run.command()).containsExactly("pull", "--platform", "linux/amd64", "--", ALPINE, "/image/image.tar");
        assertThat(run.mounts()).singleElement().satisfies(mount -> {
            assertThat(mount.source()).isEqualTo(INTO.toString());
            assertThat(mount.target()).isEqualTo("/image");
            assertThat(mount.readOnly()).isFalse();
            assertThat(mount.writableBytes()).isEqualTo(ImageCopy.BYTES);
        });
        assertThat(run.login().reference()).isEqualTo(ALPINE);
        assertThat(run.login().directory()).isEqualTo(LOGIN);
    }

    @Test
    @DisplayName("a reference that looks like an option stays a reference, and no platform asks for none")
    void anOptionLikeReferenceAndNoPlatform() {
        ContainerRun run = ImageCopy.request(ImageCopy.IMAGE, "--insecure", Optional.empty(), INTO, LOGIN);

        assertThat(run.command()).containsExactly("pull", "--", "--insecure", "/image/image.tar");
    }

    @Test
    @DisplayName("the platform crane is asked for is normalized, and a malformed one refused before any pod")
    void thePlatformAsked() {
        assertThat(ImagePlatform.normalized("LINUX/X86_64")).contains("linux/amd64");
        assertThat(ImagePlatform.normalized("linux/aarch64/8")).contains("linux/arm64");
        assertThat(ImagePlatform.normalized("linux/armhf")).contains("linux/arm/v7");
        assertThat(ImagePlatform.normalized("macOS/arm64")).contains("darwin/arm64");
        assertThat(ImagePlatform.normalized("  ")).isEmpty();
        assertThat(ImagePlatform.normalized(null)).isEmpty();
        assertThatThrownBy(() -> ImagePlatform.normalized("linux//amd64"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("is not of the form os/architecture[/variant]");
    }

    @Test
    @DisplayName("an operator's mirror replaces the pinned copy image; blank keeps it")
    void theCopyImage() {
        KubernetesExecutor.Settings settings = new KubernetesExecutor.Settings("ns", "a", KubernetesExecutor.HELPER_IMAGE,
                "1000:1000", Duration.ofMinutes(1), ScannerLimits.DEFAULT, null);
        String mirror = "mirror.acme.internal/crane@sha256:" + "c".repeat(64);

        assertThat(settings.copyImage()).isEqualTo(ImageCopy.IMAGE);
        assertThat(settings.withCopyImage("  ").copyImage()).isEqualTo(ImageCopy.IMAGE);
        assertThat(settings.withCopyImage(" " + mirror + " ").copyImage()).isEqualTo(mirror);
        assertThat(settings.withCopyImage(mirror).withRegistryCredentials(LOGIN).cutOffFrom("10.0.0.1:80").copyImage())
                .as("kept through the other withers").isEqualTo(mirror);
    }

    @Test
    @DisplayName("crane's refusal and an archive not written are failures naming the image — absent, never empty")
    void theEnd() {
        assertThat(ImageCopy.failure(ALPINE, "linux/amd64", 0, "", true)).isEmpty();
        assertThat(ImageCopy.failure(ALPINE, "linux/amd64", 0, "some progress\n", false))
                .contains("The image copy exited 0 and wrote no archive of " + ALPINE + ". It is not scanned.");
        assertThat(ImageCopy.failure(ALPINE, "linux/s390x", 1, "Error: no child with platform linux/s390x\n", false))
                .contains("The image copy could not fetch " + ALPINE + " for linux/s390x: crane exited 1, saying: "
                        + "Error: no child with platform linux/s390x. It is not scanned.");
        assertThat(ImageCopy.failure(ALPINE, " ", 2, "  \t\n", false))
                .as("no platform named, nothing said")
                .contains("The image copy could not fetch " + ALPINE + ": crane exited 2. It is not scanned.");
        assertThat(ImageCopy.failure(ALPINE, "linux/amd64", 1, "", true))
                .as("an archive beside a refusal is not believed").isPresent();
    }

    @Test
    @DisplayName("what crane said is cut at 500 characters, counted as code points")
    void theExcerpt() {
        assertThat(ImageCopy.excerpt("é".repeat(500))).isEqualTo("é".repeat(500));
        assertThat(ImageCopy.excerpt("😀".repeat(300))).as("600 UTF-16 units, 300 characters: whole")
                .isEqualTo("😀".repeat(300));
        assertThat(ImageCopy.excerpt("😀".repeat(501))).isEqualTo("😀".repeat(500) + "…");
    }

    @Test
    @DisplayName("the copied archive is checked against the platform asked, with the copy's own sentence")
    void theArchiveChecked() throws IOException {
        String amd64 = "{\"architecture\":\"amd64\",\"os\":\"linux\"}";
        String arm64 = "{\"architecture\":\"arm64\",\"os\":\"linux\",\"variant\":\"v8\"}";
        String crane = "[{\"Config\":\"sha256:aaaa\",\"RepoTags\":[\"alpine:i-was-a-digest\"],\"Layers\":[\"l1.tar.gz\"]}]";

        assertThat(ImagePlatform.refusalOfCopy(ALPINE, "linux/amd64",
                archive(Map.of("manifest.json", crane, "sha256:aaaa", amd64)))).isEmpty();
        assertThat(ImagePlatform.refusalOfCopy(ALPINE, "linux/arm64",
                archive(Map.of("manifest.json", crane, "sha256:aaaa", arm64)))).as("v8 found, none asked").isEmpty();
        assertThat(ImagePlatform.refusalOfCopy(ALPINE, "linux/arm64",
                archive(Map.of("manifest.json", crane, "sha256:aaaa", amd64))))
                .contains("The image copy fetched " + ALPINE + " as linux/amd64 where linux/arm64 was asked: a reference "
                        + "to a single image is served whatever the platform asked, and another architecture is not "
                        + "scanned in place of the one asked for.");
        assertThat(ImagePlatform.refusalOfCopy(ALPINE, "",
                archive(Map.of("manifest.json", crane, "sha256:aaaa", arm64)))).as("no platform asked").isEmpty();
        assertThat(ImagePlatform.refusalOfCopy(ALPINE, "linux/amd64", archive(Map.of("sha256:aaaa", amd64))))
                .hasValueSatisfying(refusal -> assertThat(refusal)
                        .startsWith("The archive exported for " + ALPINE + " could not be checked for linux/amd64")
                        .endsWith("It is not scanned unchecked."));
    }

    private Path archive(Map<String, String> entries) throws IOException {
        Path tar = Files.createTempFile(directory, "copied-", ".tar");
        try (TarArchiveOutputStream out = new TarArchiveOutputStream(Files.newOutputStream(tar))) {
            for (Map.Entry<String, String> named : new TreeMap<>(entries).entrySet()) {
                byte[] content = named.getValue().getBytes(StandardCharsets.UTF_8);
                TarArchiveEntry header = new TarArchiveEntry(named.getKey());
                header.setSize(content.length);
                out.putArchiveEntry(header);
                out.write(content);
                out.closeArchiveEntry();
            }
        }
        return tar;
    }
}
