package com.asmolabs.vectispire.common.domain.rules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

/** What may be fetched, from where, and under what terms. */
@DisplayName("fetching the upstream rule catalogue")
class RuleCatalogueTest {

    /** A minimal rule file, in the shape the selection actually reads: a `rules:` block with an id. */
    private static final String RULE = "rules:\n  - id: a.rule\n    languages: [python]\n";

    /** The same, with the category its author declares — both editions, as upstream carries them. */
    private static final String TAGGED_RULE = "rules:\n  - id: a.rule\n    languages: [python]\n"
            + "    metadata:\n      owasp:\n        - A01:2017 - Injection\n        - A03:2021 - Injection\n";

    private static final List<RuleCatalogue.Entry> ARCHIVE = List.of(
            new RuleCatalogue.Entry("LICENSE", "LGPL-2.1 with Commons Clause"),
            new RuleCatalogue.Entry("python/flask/sqli.yaml", TAGGED_RULE),
            new RuleCatalogue.Entry("python/django/xss.yml", RULE),
            new RuleCatalogue.Entry("java/spring/rce.yaml", RULE),
            new RuleCatalogue.Entry("java/README.md", "not a rule"),
            new RuleCatalogue.Entry(".github/workflows/ci.yaml", "not a rule"));

    @Nested
    @DisplayName("the upstream")
    class Upstream {

        @Test
        @DisplayName("refuses the repository whose licence forbids distributing its rules")
        void theForbiddenUpstreamIsRefused() {
            // Written as a check and not only in decision 0006: a refusal recorded in a document
            // is one somebody works around without knowing there was a reason.
            assertThatThrownBy(() -> RuleCatalogue.requireAllowed("semgrep/semgrep-rules"))
                    .hasMessageContaining("forbid distributing");
        }

        @Test
        @DisplayName("is the fork taken before the relicensing")
        void theAllowedUpstream() {
            assertThat(RuleCatalogue.UPSTREAM).isEqualTo("opengrep/opengrep-rules");
            RuleCatalogue.requireAllowed(RuleCatalogue.UPSTREAM);
        }
    }

    @Nested
    @DisplayName("the pin")
    class Pin {

        @Test
        @DisplayName("is a full commit, because the upstream publishes no tags at all")
        void anythingButAFullCommitIsRefused() {
            // Decision 0006 asked for a pinned tag. `opengrep/opengrep-rules` has none — only
            // `refs/heads/main` — so the requirement was unsatisfiable, and the manual procedure
            // in the README was unsatisfiable for the same reason. A commit pins harder anyway.
            assertThatThrownBy(() -> RuleCatalogue.requireCommit("main")).hasMessageContaining("40-character");
            assertThatThrownBy(() -> RuleCatalogue.requireCommit("v1.0.0")).hasMessageContaining("40-character");
            assertThatThrownBy(() -> RuleCatalogue.requireCommit(null)).hasMessageContaining("40-character");
            // An abbreviation is ambiguous by construction, and a provenance record is the one
            // place that costs.
            assertThatThrownBy(() -> RuleCatalogue.requireCommit("f1d2b56")).hasMessageContaining("40-character");
        }

        @Test
        @DisplayName("accepts a full SHA")
        void aFullShaIsAccepted() {
            RuleCatalogue.requireCommit("f1d2b562b414783763fd02a6ed2736eaed622efa");
        }
    }

    @Nested
    @DisplayName("the files that are not rules")
    class NotRules {

        /**
         * <b>One refused file makes Semgrep exit 7 and analyse nothing at all.</b> Ten fixtures in
         * this upstream reach it as configurations it rejects, and until they were excluded the
         * SAST step produced an empty result on every target, of every scan, reported as
         * "the source analysis did not run".
         */
        @Test
        @DisplayName("a Kubernetes ClusterRole is not a rule file, though it declares `rules:`")
        void aClusterRoleIsNotARuleFile() {
            // The counterexample that defeated a content-only check: `rules:` is also the field
            // where a ClusterRole holds its permissions. The rule id settles it — mandatory in
            // Semgrep's schema, absent from anything that merely borrows the word.
            RuleCatalogue.Entry fixture = new RuleCatalogue.Entry(
                    "yaml/kubernetes/security/legacy-api-clusterrole-excessive-permissions.test.yaml",
                    """
                    apiVersion: rbac.authorization.k8s.io/v1
                    kind: ClusterRole
                    metadata:
                      name: bad-role
                    rules:
                      - apiGroups:
                          - apps
                        resources:
                          - "*"
                        verbs:
                          - "*"
                    """);

            assertThat(selected(fixture)).isEmpty();
        }

        @Test
        @DisplayName("a fixture of the rule-linting rules is excluded by name, because nothing else can")
        void aDeliberatelyMalformedRuleIsExcluded() {
            // These are *deliberately* malformed rule files — that is what a fixture for a rule
            // that lints rules has to be. They carry `rules:` and an id, so no amount of reading
            // separates them from a rule file that is merely wrong. `.test.yaml` is the
            // upstream's own name for them, and here it is the only signal there is.
            RuleCatalogue.Entry fixture = new RuleCatalogue.Entry(
                    "yaml/semgrep/duplicate-id.test.yaml",
                    "rules:\n- id: unchecked-subprocess-call-1\n  patterns:\n  - pattern: subprocess.call(...)\n");

            assertThat(selected(fixture)).isEmpty();
        }

        @Test
        @DisplayName("a rule whose name merely contains \"test\" is kept")
        void aRuleIsNotAFixtureBecauseItSaysTest() {
            // The exclusion is `.test.yaml`, not the word: `python/tests/insecure-test-setup.yaml`
            // is a rule about test code and belongs in the set.
            RuleCatalogue.Entry rule = new RuleCatalogue.Entry("python/tests/insecure-test-setup.yaml", RULE);

            assertThat(selected(rule)).hasSize(1);
        }

        /**
         * What {@code select} returns for this entry alone, its language kept selectable by a
         * genuine rule beside it — otherwise excluding the entry would remove the language too,
         * and the call would fail for the wrong reason.
         */
        private List<RuleSet.UploadedFile> selected(RuleCatalogue.Entry entry) {
            String language = entry.path().substring(0, entry.path().indexOf('/'));

            List<RuleCatalogue.Entry> archive = new java.util.ArrayList<>(ARCHIVE);
            archive.add(new RuleCatalogue.Entry(language + "/genuine/rule.yaml", RULE));
            archive.add(entry);

            return RuleCatalogue.select(RuleCatalogue.describe(archive, "LICENSE"), Set.of(language)).stream()
                    .filter(file -> file.name().equals(entry.path()))
                    .toList();
        }
    }

    /**
     * <b>The upstream's ports of gitleaks' rules duplicate the secrets step.</b> Vectispire runs
     * gitleaks with its defaults; {@code generic/secrets/gitleaks/} is those rules for Semgrep. Each
     * leak then comes back as a {@code secret} issue and a {@code sast} twin — separate issues, the
     * type being in the fingerprint — and the twin stays open once the secret is triaged.
     */
    @Nested
    @DisplayName("the ports of gitleaks' rules")
    class GitleaksPorts {

        private static final List<RuleCatalogue.Entry> GENERIC = List.of(
                new RuleCatalogue.Entry("LICENSE", "LGPL-2.1 with Commons Clause"),
                new RuleCatalogue.Entry("generic/secrets/gitleaks/generic-api-key.yaml", RULE),
                new RuleCatalogue.Entry("generic/secrets/gitleaks/aws-access-token.yml", RULE),
                new RuleCatalogue.Entry("generic/secrets/security/detected-bcrypt-hash.yaml", RULE),
                new RuleCatalogue.Entry("generic/nginx/security/alias-path-traversal.yaml", RULE),
                new RuleCatalogue.Entry("python/flask/sqli.yaml", RULE));

        @Test
        @DisplayName("are left out by default, and every other generic rule is kept")
        void leftOutByDefault() {
            List<RuleSet.UploadedFile> files = RuleCatalogue.select(
                    RuleCatalogue.describe(GENERIC, "L"), Set.of("generic", "python"), false);

            assertThat(files).extracting(RuleSet.UploadedFile::name).containsExactly(
                    "generic/nginx/security/alias-path-traversal.yaml",
                    "generic/secrets/security/detected-bcrypt-hash.yaml",
                    "python/flask/sqli.yaml");
            // The overload without the option is the default, not a third behaviour.
            assertThat(RuleCatalogue.select(RuleCatalogue.describe(GENERIC, "L"), Set.of("generic", "python")))
                    .isEqualTo(files);
        }

        @Test
        @DisplayName("come in when the operator asks for them")
        void includedOnRequest() {
            List<RuleSet.UploadedFile> files = RuleCatalogue.select(
                    RuleCatalogue.describe(GENERIC, "L"), Set.of("generic"), true);

            assertThat(files).extracting(RuleSet.UploadedFile::name).containsExactly(
                    "generic/nginx/security/alias-path-traversal.yaml",
                    "generic/secrets/gitleaks/aws-access-token.yml",
                    "generic/secrets/gitleaks/generic-api-key.yaml",
                    "generic/secrets/security/detected-bcrypt-hash.yaml");
        }

        @Test
        @DisplayName("are counted apart, so the screen says what the default leaves behind")
        void countedApart() {
            RuleCatalogue.Contents contents = RuleCatalogue.describe(GENERIC, "L");

            assertThat(contents.gitleaksDuplicates()).isEqualTo(2);
            assertThat(contents.languages()).containsEntry("generic", 4);
            assertThat(RuleCatalogue.reachesGitleaksDuplicates(contents, Set.of("generic"))).isTrue();
            assertThat(RuleCatalogue.reachesGitleaksDuplicates(contents, Set.of("python"))).isFalse();
        }

        @Test
        @DisplayName("a language holding nothing else is refused in words, not stored empty")
        void nothingLeftIsRefused() {
            RuleCatalogue.Contents contents = RuleCatalogue.describe(List.of(
                    new RuleCatalogue.Entry("generic/secrets/gitleaks/generic-api-key.yaml", RULE)), "L");

            assertThatThrownBy(() -> RuleCatalogue.select(contents, Set.of("generic"), false))
                    .isInstanceOf(com.asmolabs.vectispire.common.domain.errors.InvalidInputException.class)
                    .hasMessageContaining("include the gitleaks duplicates");
        }

        @Test
        @DisplayName("the set's name says when it holds them")
        void theNameSaysSo() {
            String commit = "f1d2b562b414783763fd02a6ed2736eaed622efa";

            assertThat(RuleCatalogue.nameFor(commit, Set.of("generic"), true))
                    .isEqualTo("opengrep/opengrep-rules@f1d2b562b414 (generic) with gitleaks duplicates");
            assertThat(RuleCatalogue.nameFor(commit, Set.of("generic"), false))
                    .isEqualTo("opengrep/opengrep-rules@f1d2b562b414 (generic)");
        }
    }

    /**
     * <b>Twenty-seven files of {@code generic/secrets/security/} duplicate the secrets step too</b>:
     * each looks for a token format a dedicated default rule of gitleaks v8.30.1 already looks for. They
     * go with the ports, under the same opt-in; the rest of the directory — a bcrypt hash, a password
     * in a URI — stays, because nothing in gitleaks' defaults looks for it.
     */
    @Nested
    @DisplayName("the security/ rules gitleaks already covers")
    class GitleaksCovered {

        /**
         * The twenty-seven, spelled out here rather than read from the list under test: a fixture
         * derived from the list would follow an entry dropped from it, and pin nothing.
         */
        private static final List<String> COVERED = List.of(
                "detected-artifactory-token", "detected-aws-access-key-id-value",
                "detected-facebook-access-token", "detected-facebook-oauth", "detected-generic-api-key",
                "detected-generic-secret", "detected-github-token", "detected-google-api-key",
                "detected-google-cloud-api-key", "detected-heroku-api-key", "detected-jwt-token",
                "detected-mailchimp-api-key", "detected-mailgun-api-key", "detected-pgp-private-key-block",
                "detected-picatic-api-key", "detected-private-key", "detected-sendgrid-api-key",
                "detected-slack-token", "detected-slack-webhook", "detected-snyk-api-key",
                "detected-sonarqube-docs-api-key", "detected-square-access-token", "detected-stripe-api-key",
                "detected-stripe-restricted-api-key", "detected-telegram-bot-api-key",
                "detected-twilio-api-key", "google-maps-apikeyleak");

        /** Every listed file, as the upstream lays it out, and two the list leaves alone. */
        private static final List<RuleCatalogue.Entry> SECURITY = java.util.stream.Stream.concat(
                        COVERED.stream()
                                .map(stem -> new RuleCatalogue.Entry(
                                        "generic/secrets/security/" + stem + ".yaml", RULE)),
                        java.util.stream.Stream.of(
                                new RuleCatalogue.Entry("generic/secrets/security/detected-bcrypt-hash.yaml", RULE),
                                new RuleCatalogue.Entry(
                                        "generic/secrets/security/detected-username-and-password-in-uri.yaml", RULE)))
                .toList();

        @Test
        @DisplayName("names the twenty-seven, sorted, and none of the rules gitleaks' defaults lack")
        void theList() {
            assertThat(RuleCatalogue.GITLEAKS_COVERED_SECURITY_RULES)
                    .isSorted()
                    .containsExactlyElementsOf(COVERED)
                    .doesNotContain("detected-bcrypt-hash", "detected-aws-secret-access-key",
                            "detected-npm-registry-auth-token", "detected-username-and-password-in-uri");
        }

        @Test
        @DisplayName("each listed file is left out by default, and the unlisted ones are kept")
        void leftOutByDefault() {
            RuleCatalogue.Contents contents = RuleCatalogue.describe(SECURITY, "L");

            assertThat(RuleCatalogue.select(contents, Set.of("generic")))
                    .extracting(RuleSet.UploadedFile::name)
                    .containsExactly(
                            "generic/secrets/security/detected-bcrypt-hash.yaml",
                            "generic/secrets/security/detected-username-and-password-in-uri.yaml");
            assertThat(contents.gitleaksDuplicates()).isEqualTo(27);
            assertThat(RuleCatalogue.reachesGitleaksDuplicates(contents, Set.of("generic"))).isTrue();
        }

        @Test
        @DisplayName("all come in with the same opt-in as the ports")
        void includedOnRequest() {
            List<RuleSet.UploadedFile> files =
                    RuleCatalogue.select(RuleCatalogue.describe(SECURITY, "L"), Set.of("generic"), true);

            assertThat(files).hasSize(29);
            assertThat(files).extracting(RuleSet.UploadedFile::name)
                    .containsAll(SECURITY.stream().map(RuleCatalogue.Entry::path).toList());
        }

        @Test
        @DisplayName("are matched by their place, in either YAML spelling and any case, not by their name elsewhere")
        void matchedByTheirPlace() {
            RuleCatalogue.Contents contents = RuleCatalogue.describe(List.of(
                    new RuleCatalogue.Entry("generic/secrets/security/detected-jwt-token.yml", RULE),
                    new RuleCatalogue.Entry("Generic/Secrets/Security/detected-private-key.yaml", RULE),
                    new RuleCatalogue.Entry("generic/other/detected-jwt-token.yaml", RULE),
                    new RuleCatalogue.Entry("generic/secrets/security/detected-jwt-token-v2.yaml", RULE)), "L");

            assertThat(RuleCatalogue.select(contents, Set.of("generic")))
                    .extracting(RuleSet.UploadedFile::name)
                    .containsExactly(
                            "generic/other/detected-jwt-token.yaml",
                            "generic/secrets/security/detected-jwt-token-v2.yaml");
        }
    }

    @Nested
    @DisplayName("what the archive offers")
    class Contents {

        @Test
        @DisplayName("groups rules by language, and counts only rules")
        void languagesAreCounted() {
            RuleCatalogue.Contents contents = RuleCatalogue.describe(ARCHIVE, "LICENSE");

            // `java/README.md` is not a rule, and `.github` is not a language: a directory
            // offered as one would have somebody select scaffolding and get nothing.
            assertThat(contents.languages()).containsExactly(
                    java.util.Map.entry("java", 1), java.util.Map.entry("python", 2));
        }

        /**
         * <b>What the catalogue covers, before importing it.</b>
         *
         * <p>The OWASP grid marks a category "not covered" when no installed rule declares it. The
         * question "can A09 be covered here" is therefore not a limit of the product but a property
         * of the catalogue — and it could only be answered after importing, which is the reverse of
         * the order an operator wants.
         *
         * <p>Only the 2021 edition counts, for the reason {@code OwaspTag} gives: {@code A01} is
         * injection in 2017 and broken access control in 2021, and counting both would file
         * injection rules under a category they do not cover.
         */
        @Test
        @DisplayName("counts the OWASP categories rules declare, 2021 edition only")
        void categoriesAreCounted() {
            RuleCatalogue.Contents contents = RuleCatalogue.describe(ARCHIVE, "LICENSE");

            assertThat(contents.categories()).containsExactly(java.util.Map.entry("A03", 1));
        }

        @Test
        @DisplayName("keeps the upstream path, because it becomes the rule id")
        void thePathIsThePayload() {
            List<RuleSet.UploadedFile> files = RuleCatalogue.select(
                    RuleCatalogue.describe(ARCHIVE, "LICENSE"), Set.of("python"));

            // Semgrep derives `check_id` from the path, and the rule id enters an issue's
            // fingerprint. Flattening these names would be invisible today and would resolve
            // every SAST finding the day the upstream moved a file.
            assertThat(files).extracting(RuleSet.UploadedFile::name)
                    .containsExactly("python/django/xss.yml", "python/flask/sqli.yaml");
        }

        @Test
        @DisplayName("refuses an empty selection rather than storing a set with no rules")
        void anEmptySelectionIsRefused() {
            // A rule set containing no rules resolves the whole SAST backlog on activation —
            // the dashboard improves and nothing errors.
            assertThatThrownBy(() -> RuleCatalogue.select(RuleCatalogue.describe(ARCHIVE, "L"), Set.of()))
                    .hasMessageContaining("at least one language");
        }

        @Test
        @DisplayName("refuses a language this tag does not have")
        void unknownLanguagesAreNamed() {
            assertThatThrownBy(() -> RuleCatalogue.select(
                            RuleCatalogue.describe(ARCHIVE, "L"), Set.of("python", "cobol")))
                    .hasMessageContaining("cobol");
        }
    }

    /**
     * <b>The audit and the low-confidence rules are left out unless asked for.</b> An auditor called the
     * SAST findings mostly noise, and the catalogue says the same of these rules in its own metadata.
     */
    @Nested
    @DisplayName("the audit and low-confidence rules")
    class ConfidenceFilters {

        private static final String MIXED = "rules:\n"
                + "- id: confirmed\n  metadata:\n    subcategory:\n    - vuln\n    confidence: HIGH\n"
                + "- id: to-review\n  metadata:\n    subcategory:\n    - audit\n    confidence: MEDIUM\n"
                + "- id: often-wrong\n  metadata:\n    subcategory:\n    - vuln\n    confidence: LOW\n"
                + "- id: undeclared\n  pattern: x\n";

        private static final String LOW_PORT = "rules:\n- id: generic-api-key\n  metadata:\n    confidence: LOW\n";

        private static final List<RuleCatalogue.Entry> ARCHIVE = List.of(
                new RuleCatalogue.Entry("LICENSE", "L"),
                new RuleCatalogue.Entry("python/flask/mixed.yaml", MIXED),
                new RuleCatalogue.Entry("python/django/audit.yaml",
                        "rules:\n- id: only-audit\n  metadata:\n    subcategory: [audit]\n"),
                new RuleCatalogue.Entry("java/spring/rce.yaml", RULE),
                new RuleCatalogue.Entry(RuleCatalogue.GITLEAKS_PORTS + "generic-api-key.yaml", LOW_PORT));

        private final RuleCatalogue.Contents contents = RuleCatalogue.describe(ARCHIVE, "L");

        private List<String> idsOf(List<RuleSet.UploadedFile> files) {
            return files.stream()
                    .flatMap(file -> CatalogueRules.rulesOf(file.content()).orElseThrow().stream())
                    .map(CatalogueRules.Rule::id)
                    .toList();
        }

        @Test
        @DisplayName("by default: filtered rule by rule, a file left empty dropped, unknown metadata kept")
        void theDefaults() {
            List<RuleSet.UploadedFile> files = RuleCatalogue.select(contents, Set.of("python", "java"));

            assertThat(files).extracting(RuleSet.UploadedFile::name)
                    .containsExactly("java/spring/rce.yaml", "python/flask/mixed.yaml");
            assertThat(idsOf(files)).containsExactly("a.rule", "confirmed", "undeclared");
            // The filters at their defaults are what the shorter overloads mean.
            assertThat(RuleCatalogue.select(contents, Set.of("python", "java"), RuleCatalogue.Filters.DEFAULTS))
                    .isEqualTo(files);
            assertThat(RuleCatalogue.select(contents, Set.of("python", "java"), false)).isEqualTo(files);
        }

        @Test
        @DisplayName("a file whose rules all pass is the upstream's text, byte for byte")
        void untouchedFilesUnchanged() {
            RuleSet.UploadedFile java = RuleCatalogue.select(contents, Set.of("java")).getFirst();

            assertThat(java.content()).isSameAs(RULE);
        }

        @Test
        @DisplayName("each opt-in brings back its own rules, and only those")
        void theOptIns() {
            assertThat(idsOf(RuleCatalogue.select(contents, Set.of("python"), new RuleCatalogue.Filters(false, true, false))))
                    .containsExactly("only-audit", "confirmed", "to-review", "undeclared");
            assertThat(idsOf(RuleCatalogue.select(contents, Set.of("python"), new RuleCatalogue.Filters(false, false, true))))
                    .containsExactly("confirmed", "often-wrong", "undeclared");
            List<RuleSet.UploadedFile> everything =
                    RuleCatalogue.select(contents, Set.of("python"), new RuleCatalogue.Filters(false, true, true));
            assertThat(idsOf(everything)).containsExactly("only-audit", "confirmed", "to-review", "often-wrong", "undeclared");
            assertThat(everything.get(1).content()).isSameAs(MIXED);
        }

        /**
         * Every port of gitleaks' rules in the upstream declares {@code confidence: LOW}. Filtered like the
         * rest, the gitleaks opt-in would bring back nothing, and say nothing about it.
         */
        @Test
        @DisplayName("the gitleaks duplicates, once asked for, come whole: the confidence filter does not cancel the opt-in")
        void gitleaksOptInIsNotFilteredAway() {
            List<RuleSet.UploadedFile> files =
                    RuleCatalogue.select(contents, Set.of("generic"), new RuleCatalogue.Filters(true, false, false));

            assertThat(idsOf(files)).containsExactly("generic-api-key");
        }

        @Test
        @DisplayName("are counted by rule and by language, the gitleaks duplicates apart")
        void counted() {
            assertThat(contents.auditRules()).containsExactly(java.util.Map.entry("python", 2));
            assertThat(contents.lowConfidenceRules()).containsExactly(java.util.Map.entry("python", 1));
            assertThat(RuleCatalogue.auditRulesIn(contents, Set.of("python", "java"))).isEqualTo(2);
            assertThat(RuleCatalogue.lowConfidenceRulesIn(contents, Set.of("java"))).isZero();
        }

        @Test
        @DisplayName("a language holding only filtered rules is refused in words, not stored empty")
        void nothingLeftIsRefused() {
            RuleCatalogue.Contents onlyAudit = RuleCatalogue.describe(List.of(ARCHIVE.get(2)), "L");

            assertThatThrownBy(() -> RuleCatalogue.select(onlyAudit, Set.of("python")))
                    .isInstanceOf(com.asmolabs.vectispire.common.domain.errors.InvalidInputException.class)
                    .hasMessageContaining("include the gitleaks duplicates, the audit rules or the low-confidence rules");
        }

        @Test
        @DisplayName("the set's name says which of them it holds")
        void theNameSaysSo() {
            String commit = "f1d2b562b414783763fd02a6ed2736eaed622efa";

            assertThat(RuleCatalogue.nameFor(commit, Set.of("python"), false, true, false))
                    .isEqualTo("opengrep/opengrep-rules@f1d2b562b414 (python) with audit rules");
            assertThat(RuleCatalogue.nameFor(commit, Set.of("generic"), true, true, true)).isEqualTo(
                    "opengrep/opengrep-rules@f1d2b562b414 (generic) with gitleaks duplicates, audit rules, low-confidence rules");
            assertThat(RuleCatalogue.nameFor(commit, Set.of("python"), false, false, false))
                    .isEqualTo("opengrep/opengrep-rules@f1d2b562b414 (python)");
        }
    }
}
