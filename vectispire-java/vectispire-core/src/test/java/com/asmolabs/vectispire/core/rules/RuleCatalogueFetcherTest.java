package com.asmolabs.vectispire.core.rules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.asmolabs.vectispire.common.domain.rules.RuleCatalogue;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * What the rule fetch keeps from the checkout it clones, pinned on a local tree.
 *
 * <p>The clone itself needs the network and a fixed upstream, so it stays out of the unit suite;
 * what is decided locally — which files are read, where the licence must be, and that its absence
 * is a refusal — had no test at all.
 */
@DisplayName("reading a fetched rule catalogue")
class RuleCatalogueFetcherTest {

    @Test
    @DisplayName("keeps the rule files and the licence, and nothing from .git, tests or docs")
    void readsOnlyWhatMatters(@TempDir Path checkout) throws Exception {
        write(checkout, "LICENSE", "Semgrep Rules License v1.0");
        write(checkout, "python/lang/eval.yaml", "rules: []");
        write(checkout, "java/spring/csrf.yml", "rules: []");
        write(checkout, "README.md", "docs");
        write(checkout, "python/lang/eval.py", "eval(x)");
        write(checkout, ".git/config", "[core]");
        write(checkout, ".git/hooks/pre.yaml", "not a rule");

        List<String> paths = RuleCatalogueFetcher.read(checkout).stream().map(RuleCatalogue.Entry::path).toList();

        assertThat(paths).containsExactlyInAnyOrder("LICENSE", "python/lang/eval.yaml", "java/spring/csrf.yml");
    }

    @Test
    @DisplayName("takes the licence at the root, not one belonging to a sub-folder")
    void theLicenceIsTheRootOne(@TempDir Path checkout) throws Exception {
        write(checkout, "vendored/LICENSE", "somebody else's terms");
        write(checkout, "LICENSE.md", "the catalogue's terms");

        assertThat(RuleCatalogueFetcher.licenceOf(RuleCatalogueFetcher.read(checkout))).isEqualTo("the catalogue's terms");
    }

    @Test
    @DisplayName("refuses a catalogue with no licence at its root rather than offering rules nobody agreed to")
    void noLicenceIsARefusal(@TempDir Path checkout) throws Exception {
        write(checkout, "python/lang/eval.yaml", "rules: []");
        write(checkout, "vendored/LICENSE", "not the catalogue's");

        assertThatThrownBy(() -> RuleCatalogueFetcher.licenceOf(RuleCatalogueFetcher.read(checkout)))
                .isInstanceOf(RuleCatalogueFetcher.FetchFailureException.class)
                .hasMessageContaining("No LICENSE file at the root");
    }

    @Test
    @DisplayName("reads nothing through a link the upstream committed: a linked licence is no licence")
    void aLinkIsNeverFollowed(@TempDir Path checkout, @TempDir Path host) throws Exception {
        // A committed `LICENSE -> /run/secrets/encryption_key` was followed, read from this host and shown
        // on the licence preview; a linked rule file was stored as a rule.
        Path secret = host.resolve("encryption_key");
        Files.writeString(secret, "the host's own secret");
        Path hostRules = host.resolve("rules");
        write(hostRules, "stolen.yaml", "rules: [the host's]");
        Files.createSymbolicLink(checkout.resolve("LICENSE"), secret);
        Files.createDirectories(checkout.resolve("python"));
        Files.createSymbolicLink(checkout.resolve("python/linked.yaml"), hostRules.resolve("stolen.yaml"));
        Files.createSymbolicLink(checkout.resolve("linked-directory"), hostRules);
        write(checkout, "python/lang/eval.yaml", "rules: []");

        List<RuleCatalogue.Entry> read = RuleCatalogueFetcher.read(checkout);

        assertThat(read).extracting(RuleCatalogue.Entry::path).containsExactly("python/lang/eval.yaml");
        assertThat(read).extracting(RuleCatalogue.Entry::content).noneMatch(content -> content.contains("host"));
        assertThatThrownBy(() -> RuleCatalogueFetcher.licenceOf(read))
                .isInstanceOf(RuleCatalogueFetcher.FetchFailureException.class)
                .hasMessageContaining("No LICENSE file at the root");
    }

    private static void write(Path root, String relative, String content) throws Exception {
        Path file = root.resolve(relative);
        Files.createDirectories(file.getParent());
        Files.writeString(file, content);
    }

    @Test
    @DisplayName("two previews in a row clone the upstream once, not twice")
    void thePreviewIsNotAClonePerRequest() {
        // Each GET cloned GitHub into a temporary checkout, and any governance reader could ask
        // in a loop.
        java.util.concurrent.atomic.AtomicInteger clones = new java.util.concurrent.atomic.AtomicInteger();
        RuleCatalogueFetcher counting = new RuleCatalogueFetcher(java.time.Clock.systemUTC()) {
            @Override
            public Fetched fetch() {
                clones.incrementAndGet();
                return new Fetched("abc123",
                        new com.asmolabs.vectispire.common.domain.rules.RuleCatalogue.Contents(
                                java.util.Map.of("java", 3), java.util.Map.of("security", 3), "LICENCE TEXT", java.util.List.of(), 0,
                                java.util.Map.of(), java.util.Map.of()),
                        "digest");
            }
        };

        counting.preview();
        RuleCatalogueFetcher.Preview second = counting.preview();

        org.assertj.core.api.Assertions.assertThat(clones.get()).isEqualTo(1);
        org.assertj.core.api.Assertions.assertThat(second.licenceSha256()).isEqualTo("digest");
    }
}
