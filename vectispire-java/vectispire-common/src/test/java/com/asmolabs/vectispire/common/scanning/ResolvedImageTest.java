package com.asmolabs.vectispire.common.scanning;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** The digest the Docker daemon resolved a scanner's image to, as a scan's evidence records it (decision 0049 §1). */
@DisplayName("the image digest an inspect resolves")
class ResolvedImageTest {

    private static final String A = "sha256:" + "a".repeat(64);
    private static final String B = "sha256:" + "b".repeat(64);

    @Test
    @DisplayName("is the entry of the reference's own repository, whatever its tag, digest or Docker Hub prefix")
    void theReferencesRepository() {
        List<String> repoDigests = List.of("mirror.example/anchore/syft@" + B, "anchore/syft@" + A);

        assertThat(ContainerRunner.ResolvedImage.digestOf("anchore/syft@" + A, repoDigests)).contains(A);
        assertThat(ContainerRunner.ResolvedImage.digestOf("docker.io/anchore/syft:v1.18.1", repoDigests)).contains(A);
        assertThat(ContainerRunner.ResolvedImage.digestOf("mirror.example/anchore/syft:latest", repoDigests)).contains(B);
        assertThat(ContainerRunner.ResolvedImage.digestOf("docker.io/library/busybox:1", List.of("busybox@" + A)))
                .contains(A);
    }

    @Test
    @DisplayName("is the one digest every entry agrees on, or absent — never the first of several that disagree")
    void neverGuessed() {
        assertThat(ContainerRunner.ResolvedImage.digestOf("registry.local/syft:1", List.of("a/syft@" + A, "b/syft@" + A)))
                .contains(A);
        assertThat(ContainerRunner.ResolvedImage.digestOf("registry.local/syft:1", List.of("a/syft@" + A, "b/syft@" + B)))
                .isEmpty();
        assertThat(ContainerRunner.ResolvedImage.digestOf("built-locally:1", List.of())).isEmpty();
        assertThat(ContainerRunner.ResolvedImage.digestOf("built-locally:1", null)).isEmpty();
    }
}
