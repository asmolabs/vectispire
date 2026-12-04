package com.asmolabs.vectispire.common.domain.issues;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.asmolabs.vectispire.common.domain.errors.InvalidInputException;
import java.time.Duration;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The glob a standing triage rule names its files by (decision 0050 §2): {@code **}, {@code *}, {@code ?} and
 * literal segments, matched without a regular expression.
 */
@DisplayName("a standing rule's path glob")
class PathGlobTest {

    @ParameterizedTest(name = "{0} covers {1}: {2}")
    @CsvSource({
            "src/test/**, src/test/Fixtures.java, true",
            "src/test/**, src/test/a/b/c/key.json, true",
            "src/test/**, src/main/App.java, false",
            // A directory whose name merely starts like the literal is another directory.
            "src/test/**, src/tests/x.java, false",
            "**/fixtures/**, a/b/fixtures/c.json, true",
            "**/fixtures/**, fixtures/c.json, true",
            "**/fixtures/**, a/fixtures.json, false",
            "**/__tests__/*.js, web/__tests__/login.js, true",
            "**/__tests__/*.js, web/__tests__/deep/login.js, false",
            "test/*.json, test/a.json, true",
            "test/*.json, test/a.yaml, false",
            "test/?.json, test/a.json, true",
            "test/?.json, test/ab.json, false",
            // The repository's root, however a scanner spells it.
            "src/test/**, ./src/test/x, true",
            "src/test/**, /src/test/x, true",
            // Case is the scanner's: a rule does not fold it.
            "src/test/**, src/Test/x, false",
            "**, anything/at/all.txt, true"
    })
    void matches(String pattern, String path, boolean covered) {
        assertThat(PathGlob.parse(pattern).matches(path)).isEqualTo(covered);
    }

    @Test
    @DisplayName("a finding with no path is covered by ** alone")
    void noPathIsCoveredOnlyByEverything() {
        assertThat(PathGlob.parse("**").matches(null)).isTrue();
        assertThat(PathGlob.parse("**").matches("")).isTrue();
        assertThat(PathGlob.parse("*").matches(null)).isFalse();
        assertThat(PathGlob.parse("src/test/**").matches(null)).isFalse();
    }

    @ParameterizedTest(name = "{0} names a directory: {1}")
    @CsvSource({
            "src/test/**, true",
            "**/fixtures/**, true",
            "**/fixtures/*.json, true",
            "test/*.json, true",
            "**, false",
            "*, false",
            "**/*.json, false",
            // A literal file name is not a directory.
            "**/config.json, false",
            "*/fixtures*/**, false"
    })
    void directories(String pattern, boolean directory) {
        assertThat(PathGlob.parse(pattern).namesADirectory()).isEqualTo(directory);
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {" ", "/src/test/**", "src\\test\\**", "src/[ab]/**", "src/{a,b}/**", "src//test",
            "src/test/", "../secrets/**", "./src/**", "src/**test/x"})
    @DisplayName("a pattern this matcher does not read is refused, never read leniently")
    void refusesWhatItDoesNotSupport(String pattern) {
        assertThatThrownBy(() -> PathGlob.parse(pattern)).isInstanceOf(InvalidInputException.class);
    }

    @Test
    void refusesAnOverlongPattern() {
        assertThatThrownBy(() -> PathGlob.parse("a/".repeat(250) + "b"))
                .isInstanceOf(InvalidInputException.class)
                .hasMessageContaining("500");
    }

    /**
     * The reason this is not a regular expression: a backtracking engine given {@code *a*a*a*a*a*b} over a long run
     * of {@code a} takes exponential time. The table here is bounded by the product of the lengths.
     */
    @Test
    @Timeout(5)
    @DisplayName("the worst input a scanner could write costs the product of the lengths, not more")
    void costIsBounded() {
        PathGlob glob = PathGlob.parse("**/" + "*a".repeat(40) + "*b/**/" + "*a".repeat(40) + "*b");
        String path = ("a".repeat(400) + "/").repeat(20) + "a".repeat(400);
        long started = System.nanoTime();
        assertThat(glob.matches(path)).isFalse();
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(5));
    }
}
