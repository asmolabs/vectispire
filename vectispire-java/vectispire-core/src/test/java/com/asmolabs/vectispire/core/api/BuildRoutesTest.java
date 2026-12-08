package com.asmolabs.vectispire.core.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * {@code GET /api/v1/build}, which the footer reads to say which build an installation runs.
 *
 * <p>What it serves is checked against the source rather than against a literal: the version against
 * {@code gradle.properties}, the commit against the checkout the suite runs in. A literal would pass
 * on a build-info that stopped carrying the commit, which is the wiring this route exists to show — a
 * field Gradle writes and nothing reads is the defect {@code ExportVersionTest} was written for.
 */
@DisplayName("GET /api/v1/build")
class BuildRoutesTest extends ApiTestBase {

    @Test
    @DisplayName("tells any signed-in account the version and the full commit it was built from")
    void anyAccountReadsTheBuild() throws Exception {
        mvc.perform(authenticated(get("/api/v1/build"), asReader()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.version").value(gradleVersion()))
                .andExpect(jsonPath("$.commit").value(checkedOutCommit()));
    }

    @Test
    @DisplayName("tells nothing to somebody who has not signed in")
    void anonymousIsRefused() throws Exception {
        // The exact build names the published defects the server still carries; the sign-in page,
        // which is anonymous, has no use for it.
        mvc.perform(get("/api/v1/build")).andExpect(status().isUnauthorized());
    }

    private static String gradleVersion() throws IOException {
        Matcher matcher = Pattern.compile("^version=(.+)$", Pattern.MULTILINE)
                .matcher(Files.readString(Path.of("../gradle.properties"), StandardCharsets.UTF_8));
        assertThat(matcher.find()).as("gradle.properties states a version").isTrue();
        return matcher.group(1).trim();
    }

    /**
     * What the build was made from: {@code GITHUB_SHA} on a runner, the checkout's {@code HEAD}
     * elsewhere — the order the build reads them in.
     *
     * <p><b>Not {@code git} on a runner.</b> The {@code jvm} job runs in {@code eclipse-temurin:25-jdk},
     * which has no {@code git}: {@code actions/checkout} then downloads the tree without {@code .git},
     * and asking git failed the first run of this test while the route served the right commit.
     */
    private static String checkedOutCommit() throws IOException, InterruptedException {
        String runner = System.getenv("GITHUB_SHA");
        if (runner != null && !runner.isBlank()) {
            return runner.trim().toLowerCase(java.util.Locale.ROOT);
        }
        Process git = new ProcessBuilder("git", "rev-parse", "HEAD").redirectErrorStream(true).start();
        String out = new String(git.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
        assertThat(git.waitFor()).as("git rev-parse HEAD: %s", out).isZero();
        return out;
    }
}
