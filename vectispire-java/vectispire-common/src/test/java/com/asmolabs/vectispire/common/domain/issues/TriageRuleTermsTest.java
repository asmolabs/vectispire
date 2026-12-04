package com.asmolabs.vectispire.common.domain.issues;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.asmolabs.vectispire.common.domain.errors.InvalidInputException;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

/**
 * What a standing triage rule may say (decision 0050 §2 and §5), and what it matches.
 *
 * <p>The secret cases are the point: a rule cannot tell a placeholder from a live credential, so a secret rule is
 * held to one scanner rule, a directory, a quarter, and two people.
 */
@DisplayName("a standing triage rule's terms")
class TriageRuleTermsTest {

    private static final Instant NOW = Instant.parse("2026-12-04T10:00:00Z");

    private static TriageRuleTerms.Proposal secret(String identifier, String path, Duration review) {
        return new TriageRuleTerms.Proposal("secret", identifier, path, null, "not_affected",
                "component_not_present", "Placeholders written for the tests", NOW.plus(review));
    }

    private static TriageRuleTerms.Proposal sast(String status, String justification, Duration review) {
        return new TriageRuleTerms.Proposal("sast", null, "src/test/**", null, status, justification,
                "Test code never deployed", NOW.plus(review));
    }

    @Nested
    @DisplayName("for a secret")
    class Secrets {

        @Test
        @DisplayName("a narrow rule passes, and always takes two people")
        void narrowPasses() {
            TriageRuleTerms.Terms terms = TriageRuleTerms.validate(
                    secret("generic-api-key", "src/test/**", Duration.ofDays(90)), NOW);

            assertThat(terms.match().identifier()).isEqualTo("generic-api-key");
            assertThat(terms.alwaysTakesTwoPeople()).isTrue();
        }

        @Test
        @DisplayName("names one scanner rule: a rule over every kind of secret is refused")
        void identifierRequired() {
            assertThatThrownBy(() -> TriageRuleTerms.validate(secret(null, "src/test/**", Duration.ofDays(30)), NOW))
                    .isInstanceOf(InvalidInputException.class)
                    .hasMessageContaining("one scanner rule exactly");
            assertThatThrownBy(() -> TriageRuleTerms.validate(secret("  ", "src/test/**", Duration.ofDays(30)), NOW))
                    .isInstanceOf(InvalidInputException.class);
        }

        @Test
        @DisplayName("names a directory: **, * and **/*.json are refused")
        void directoryRequired() {
            for (String everywhere : new String[] {"**", "*", "**/*.json", "**/config.json"}) {
                assertThatThrownBy(() -> TriageRuleTerms.validate(
                                secret("generic-api-key", everywhere, Duration.ofDays(30)), NOW))
                        .as(everywhere)
                        .isInstanceOf(InvalidInputException.class)
                        .hasMessageContaining("directory");
            }
        }

        @Test
        @DisplayName("is reviewed within 90 days, where another type may wait a year")
        void quarterly() {
            assertThatThrownBy(() -> TriageRuleTerms.validate(
                            secret("generic-api-key", "src/test/**", Duration.ofDays(91)), NOW))
                    .isInstanceOf(InvalidInputException.class)
                    .hasMessageContaining("90");
            assertThat(TriageRuleTerms.validate(sast("will_not_fix", null, Duration.ofDays(91)), NOW)).isNotNull();
        }

        @Test
        @DisplayName("matches its rule id exactly, never a longer one")
        void exactIdentifier() {
            TriageRuleTerms.Match match = TriageRuleTerms.validate(
                    secret("jwt", "src/test/**", Duration.ofDays(30)), NOW).match();

            assertThat(match.matches(new TriageRuleTerms.Candidate("secret", "jwt", "src/test/a.json", null))).isTrue();
            assertThat(match.matches(new TriageRuleTerms.Candidate("secret", "jwt-token", "src/test/a.json", null)))
                    .isFalse();
            assertThat(match.matches(new TriageRuleTerms.Candidate("secret", "JWT", "src/test/a.json", null))).isFalse();
            assertThat(match.matches(new TriageRuleTerms.Candidate("secret", "jwt", "src/main/a.json", null))).isFalse();
            assertThat(match.matches(new TriageRuleTerms.Candidate("sast", "jwt", "src/test/a.json", null))).isFalse();
        }
    }

    @Nested
    @DisplayName("for any type")
    class AnyType {

        @Test
        @DisplayName("a rule never declares fixed: it cannot know a finding not yet seen is repaired")
        void fixedRefused() {
            assertThatThrownBy(() -> TriageRuleTerms.validate(sast("fixed", null, Duration.ofDays(30)), NOW))
                    .isInstanceOf(InvalidInputException.class)
                    .hasMessageContaining("fixed");
        }

        @Test
        @DisplayName("a rule settles: affected, under_review and pending_approval are refused")
        void nonSettlingRefused() {
            for (String status : new String[] {"affected", "under_review", "pending_approval", "nonsense", null}) {
                assertThatThrownBy(() -> TriageRuleTerms.validate(sast(status, null, Duration.ofDays(30)), NOW))
                        .as(String.valueOf(status))
                        .isInstanceOf(InvalidInputException.class);
            }
        }

        @Test
        @DisplayName("not_affected carries its VEX justification, will_not_fix none (decision 0041)")
        void justifications() {
            assertThatThrownBy(() -> TriageRuleTerms.validate(sast("not_affected", null, Duration.ofDays(30)), NOW))
                    .isInstanceOf(InvalidInputException.class)
                    .hasMessageContaining("justification");
            assertThatThrownBy(() -> TriageRuleTerms.validate(
                            sast("will_not_fix", "component_not_present", Duration.ofDays(30)), NOW))
                    .isInstanceOf(InvalidInputException.class);
            assertThatThrownBy(() -> TriageRuleTerms.validate(sast("not_affected", "made_up", Duration.ofDays(30)), NOW))
                    .isInstanceOf(InvalidInputException.class);
            assertThat(TriageRuleTerms.validate(sast("not_affected", "component_not_present", Duration.ofDays(30)), NOW)
                    .decision().justification()).isEqualTo(VexJustification.COMPONENT_NOT_PRESENT);
        }

        @Test
        @DisplayName("a review date is required, in the future, and at most a year away")
        void reviewDate() {
            assertThatThrownBy(() -> TriageRuleTerms.validate(new TriageRuleTerms.Proposal("sast", null, "src/test/**",
                            null, "will_not_fix", null, "why", null), NOW))
                    .isInstanceOf(InvalidInputException.class)
                    .hasMessageContaining("review date");
            assertThatThrownBy(() -> TriageRuleTerms.validate(sast("will_not_fix", null, Duration.ZERO), NOW))
                    .isInstanceOf(InvalidInputException.class);
            assertThatThrownBy(() -> TriageRuleTerms.validate(sast("will_not_fix", null, Duration.ofDays(366)), NOW))
                    .isInstanceOf(InvalidInputException.class)
                    .hasMessageContaining("365");
            assertThat(TriageRuleTerms.validate(sast("will_not_fix", null, Duration.ofDays(365)), NOW)).isNotNull();
        }

        @Test
        @DisplayName("the comment is required: it says why the class is harmless")
        void comment() {
            assertThatThrownBy(() -> TriageRuleTerms.validate(new TriageRuleTerms.Proposal("sast", null, "src/test/**",
                            null, "will_not_fix", null, "  ", NOW.plus(Duration.ofDays(30))), NOW))
                    .isInstanceOf(InvalidInputException.class)
                    .hasMessageContaining("comment");
        }

        @Test
        @DisplayName("a tool-scoped type names its tool, and no other type may")
        void tools() {
            assertThatThrownBy(() -> TriageRuleTerms.validate(new TriageRuleTerms.Proposal("plugin", "R1", "src/**",
                            null, "will_not_fix", null, "why", NOW.plus(Duration.ofDays(30))), NOW))
                    .isInstanceOf(InvalidInputException.class)
                    .hasMessageContaining("tool key");
            assertThatThrownBy(() -> TriageRuleTerms.validate(new TriageRuleTerms.Proposal("sast", null, "src/**",
                            "plugin:x", "will_not_fix", null, "why", NOW.plus(Duration.ofDays(30))), NOW))
                    .isInstanceOf(InvalidInputException.class);

            TriageRuleTerms.Match match = TriageRuleTerms.validate(new TriageRuleTerms.Proposal("plugin", "R1",
                    "src/**", "plugin:lint", "will_not_fix", null, "why", NOW.plus(Duration.ofDays(30))), NOW).match();
            assertThat(match.matches(new TriageRuleTerms.Candidate("plugin", "R1", "src/a.c", "plugin:lint"))).isTrue();
            assertThat(match.matches(new TriageRuleTerms.Candidate("plugin", "R1", "src/a.c", "plugin:other"))).isFalse();
        }

        @Test
        @DisplayName("a rule over a type that is not a secret takes two people only as four-eyes says")
        void onlySecretsAlwaysTakeTwo() {
            assertThat(TriageRuleTerms.validate(sast("will_not_fix", null, Duration.ofDays(30)), NOW)
                    .alwaysTakesTwoPeople()).isFalse();
        }

        @Test
        @DisplayName("an unknown type is refused")
        void unknownType() {
            assertThatThrownBy(() -> TriageRuleTerms.validate(new TriageRuleTerms.Proposal("everything", null, "**",
                            null, "will_not_fix", null, "why", NOW.plus(Duration.ofDays(30))), NOW))
                    .isInstanceOf(InvalidInputException.class);
        }
    }
}
