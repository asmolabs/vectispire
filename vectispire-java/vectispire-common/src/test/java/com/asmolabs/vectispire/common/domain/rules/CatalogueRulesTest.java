package com.asmolabs.vectispire.common.domain.rules;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

/**
 * Cutting a catalogue file at its rules, and writing it back with the ones that pass.
 *
 * <p>The layouts below are the upstream's own. The reader was checked against a YAML parser on every
 * rule file of {@code opengrep/opengrep-rules} at {@code f1d2b562b414} — 2,007 rules in 1,934 files, the
 * same id, confidence and subcategory for each, and the 32 files holding several rules rewritten to exactly
 * the rules that remained. These tests pin the shapes that check depended on.
 */
@DisplayName("a catalogue file, rule by rule")
class CatalogueRulesTest {

    /** Three rules in one file, as the upstream writes them: items at the margin, the sequence under the key. */
    private static final String THREE = """
            # A comment the upstream keeps above its rules.
            rules:
            - id: first.rule
              languages: [python]
              message: |
                A message whose block scalar
                - looks like an item, and is not.
              severity: ERROR
              pattern: eval(...)
              metadata:
                category: security
                subcategory:
                - vuln
                confidence: HIGH
            - id: second.rule
              languages: [python]
              message: m
              severity: WARNING
              pattern: exec(...)
              metadata:
                subcategory:
                - audit
                confidence: MEDIUM
                references:
                - https://example.org
            - id: third.rule
              languages: [python]
              message: m
              severity: INFO
              pattern: pickle.loads(...)
              metadata:
                confidence: LOW
            """;

    @Nested
    @DisplayName("reading")
    class Reading {

        @Test
        @DisplayName("finds every rule of a file, each with its own id, confidence and subcategories")
        void everyRule() {
            List<CatalogueRules.Rule> rules = CatalogueRules.rulesOf(THREE).orElseThrow();

            assertThat(rules).extracting(CatalogueRules.Rule::id).containsExactly("first.rule", "second.rule", "third.rule");
            assertThat(rules).extracting(CatalogueRules.Rule::confidence)
                    .containsExactly(Optional.of("HIGH"), Optional.of("MEDIUM"), Optional.of("LOW"));
            assertThat(rules).extracting(CatalogueRules.Rule::subcategories)
                    .containsExactly(Set.of("vuln"), Set.of("audit"), Set.of());
            assertThat(rules).extracting(CatalogueRules.Rule::isAudit).containsExactly(false, true, false);
            assertThat(rules).extracting(CatalogueRules.Rule::isLowConfidence).containsExactly(false, false, true);
        }

        @Test
        @DisplayName("reads the indented layout, the inline lists, quotes and a lower-case value the same way")
        void otherLayouts() {
            String indented = """
                    rules:
                      - id: indented.rule
                        metadata:
                          subcategory: [vuln, "audit"]
                          confidence: 'low'
                      - id: second
                        metadata: {confidence: LOW}
                    """;

            List<CatalogueRules.Rule> rules = CatalogueRules.rulesOf(indented).orElseThrow();

            assertThat(rules.get(0).subcategories()).containsExactlyInAnyOrder("vuln", "audit");
            assertThat(rules.get(0).isLowConfidence()).isTrue();
            // A flow mapping is not read: what is not read is unknown, and unknown is not low.
            assertThat(rules.get(1).isLowConfidence()).isFalse();
        }

        @Test
        @DisplayName("a rule that declares nothing is neither audit nor low: unknown is not low")
        void unknownIsNotLow() {
            CatalogueRules.Rule rule = CatalogueRules.rulesOf("rules:\n- id: bare\n  pattern: x\n")
                    .orElseThrow().getFirst();

            assertThat(rule.confidence()).isEmpty();
            assertThat(rule.subcategories()).isEmpty();
            assertThat(rule.isAudit()).isFalse();
            assertThat(rule.isLowConfidence()).isFalse();
        }

        @Test
        @DisplayName("a confidence nested deeper than the metadata's own keys is not the rule's")
        void onlyTheMetadatasOwnKeys() {
            String nested = """
                    rules:
                    - id: nested
                      metadata:
                        source:
                          confidence: LOW
                          subcategory: [audit]
                    """;

            CatalogueRules.Rule rule = CatalogueRules.rulesOf(nested).orElseThrow().getFirst();

            assertThat(rule.isLowConfidence()).isFalse();
            assertThat(rule.isAudit()).isFalse();
        }

        @Test
        @DisplayName("a layout it cannot cut safely is not read at all")
        void unreadableLayouts() {
            assertThat(CatalogueRules.rulesOf("not: a rule file\n")).isEmpty();
            assertThat(CatalogueRules.rulesOf("rules: []\n")).isEmpty();
            // An item without an id is not a rule this can account for.
            assertThat(CatalogueRules.rulesOf("rules:\n- pattern: x\n")).isEmpty();
        }
    }

    @Nested
    @DisplayName("keeping")
    class Keeping {

        @Test
        @DisplayName("writes the file back with only the rules that pass, every kept byte as it was")
        void perRule() {
            String kept = CatalogueRules.keep(THREE, rule -> !rule.isAudit()).orElseThrow();

            assertThat(kept).startsWith("# A comment the upstream keeps above its rules.\nrules:\n- id: first.rule\n");
            assertThat(kept).contains("- looks like an item, and is not.").contains("- id: third.rule");
            assertThat(kept).doesNotContain("second.rule").doesNotContain("exec(...)").doesNotContain("example.org");
            assertThat(CatalogueRules.rulesOf(kept).orElseThrow()).extracting(CatalogueRules.Rule::id)
                    .containsExactly("first.rule", "third.rule");
        }

        @Test
        @DisplayName("never changes a rule's id, which enters every issue's fingerprint")
        void idsUnchanged() {
            String kept = CatalogueRules.keep(THREE, rule -> !rule.isLowConfidence()).orElseThrow();

            assertThat(CatalogueRules.rulesOf(kept).orElseThrow()).extracting(CatalogueRules.Rule::id)
                    .containsExactly("first.rule", "second.rule");
            // The same ids `RuleSet` counts and the activation guard compares.
            assertThat(RuleSet.ruleIdsOf(List.of(new RuleSet.StoredFile("rule-0001.yaml", "x.yaml", kept))))
                    .containsExactlyInAnyOrder("first.rule", "second.rule");
        }

        @Test
        @DisplayName("hands back the very same text when every rule passes, so the set's hash does not move")
        void unchangedWhenAllPass() {
            assertThat(CatalogueRules.keep(THREE, rule -> true)).containsSame(THREE);
        }

        @Test
        @DisplayName("has nothing to hand back when no rule passes: the file is dropped")
        void droppedWhenNonePass() {
            assertThat(CatalogueRules.keep(THREE, rule -> false)).isEmpty();
        }

        @Test
        @DisplayName("keeps a file it cannot cut whole, rather than guess")
        void unreadableIsKeptWhole() {
            String odd = "rules: []\n";

            assertThat(CatalogueRules.keep(odd, rule -> false)).containsSame(odd);
        }

        @Test
        @DisplayName("keeps what follows the rule list, and a file without a final newline")
        void tailAndNoFinalNewline() {
            String file = "rules:\n- id: a\n  metadata:\n    confidence: LOW\n- id: b\n  pattern: x";

            assertThat(CatalogueRules.keep(file, rule -> !rule.isLowConfidence()))
                    .contains("rules:\n- id: b\n  pattern: x");
        }
    }
}
