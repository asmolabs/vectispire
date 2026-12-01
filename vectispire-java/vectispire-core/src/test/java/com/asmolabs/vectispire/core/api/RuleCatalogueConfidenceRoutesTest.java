package com.asmolabs.vectispire.core.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.doReturn;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.asmolabs.vectispire.common.domain.audit.AuditOperation;
import com.asmolabs.vectispire.common.domain.rules.RuleCatalogue;
import com.asmolabs.vectispire.core.audit.persistence.AuditLogRepository;
import com.asmolabs.vectispire.core.issues.persistence.IssueEntity;
import com.asmolabs.vectispire.core.issues.persistence.IssueRepository;
import com.asmolabs.vectispire.core.rules.RuleCatalogueFetcher;
import com.asmolabs.vectispire.core.rules.RuleSetLosesIssuesException;
import com.asmolabs.vectispire.core.rules.persistence.SemgrepRuleSetEntity;
import com.asmolabs.vectispire.core.rules.persistence.SemgrepRuleSetRepository;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

/**
 * Importing the upstream catalogue leaves its {@code audit} and low-confidence rules out unless asked for.
 *
 * <p><b>Why.</b> An auditor reading Vectispire's SAST findings called them mostly false positives, and the
 * catalogue says as much of its own rules: an {@code audit} rule flags a construct to review, not a
 * confirmed flaw, and {@code LOW} is its author's word for a match that is often wrong. At the commit this
 * was written against, the two together were more than half the catalogue.
 *
 * <p>The fixture's Python file holds four rules, so the test sees the cut happen <b>inside</b> a file: the
 * file reaches the store with only the rules that pass, under its own path, with their ids unchanged.
 */
@DisplayName("importing the rule catalogue leaves the audit and low-confidence rules out unless asked")
class RuleCatalogueConfidenceRoutesTest extends ApiTestBase {

    private static final String COMMIT = "0a1b2c3d4e5f60718293a4b5c6d7e8f901234567";

    /** One per class, so that the issues and sets of another class's run are never this one's. */
    private static final String RUN = UUID.randomUUID().toString().substring(0, 8);

    private static final String CONFIRMED = "confirmed-sqli-" + RUN;
    private static final String AUDIT = "audit-exec-" + RUN;
    private static final String LOW = "low-confidence-xss-" + RUN;
    private static final String UNDECLARED = "undeclared-" + RUN;
    private static final String ONLY_AUDIT = "only-audit-" + RUN;

    private static final String MIXED = "python/flask/security/mixed.yaml";
    private static final String ALL_AUDIT = "python/django/security/audit/all-audit.yaml";

    private static final RuleCatalogueFetcher.Fetched FETCHED = new RuleCatalogueFetcher.Fetched(
            COMMIT,
            RuleCatalogue.describe(List.of(
                            new RuleCatalogue.Entry("LICENSE", "LGPL-2.1 with Commons Clause"),
                            new RuleCatalogue.Entry(MIXED, "rules:\n"
                                    + rule(CONFIRMED, "HIGH", "vuln")
                                    + rule(AUDIT, "MEDIUM", "audit")
                                    + rule(LOW, "LOW", "vuln")
                                    + rule(UNDECLARED, null, null)),
                            new RuleCatalogue.Entry(ALL_AUDIT, "rules:\n" + rule(ONLY_AUDIT, "HIGH", "audit"))),
                    "LGPL-2.1 with Commons Clause"),
            "licence-digest");

    @MockitoSpyBean
    private RuleCatalogueFetcher fetcher;

    @Autowired
    private SemgrepRuleSetRepository ruleSets;

    @Autowired
    private AuditLogRepository auditLogs;

    @Autowired
    private IssueRepository issues;

    @BeforeEach
    void aFixedArchive() {
        doReturn(FETCHED).when(fetcher).fetch();
        // The preview is kept ten minutes in a bean every class of this context shares: another class's
        // archive would answer this one's preview.
        org.springframework.test.util.ReflectionTestUtils.setField(fetcher, "preview", null);
    }

    @Test
    @DisplayName("the preview counts the rules each filter leaves out, by language")
    void thePreviewCountsThem() throws Exception {
        mvc.perform(authenticated(get("/api/v1/rule-sets/catalogue"), asCiso()))
                .andExpect(status().isOk())
                // Files, as before: the count a language is chosen by.
                .andExpect(jsonPath("$.languages.python").value(2))
                // Rules, not files: the mixed file holds one of each.
                .andExpect(jsonPath("$.auditRules.python").value(2))
                .andExpect(jsonPath("$.lowConfidenceRules.python").value(1));
    }

    @Test
    @DisplayName("by default: cut rule by rule, a file left empty dropped, the ids unchanged, and the entry says so")
    void leftOutByDefault() throws Exception {
        long id = importing(Map.of());

        SemgrepRuleSetEntity stored = ruleSets.findById(id).orElseThrow();
        assertThat(stored.getFiles())
                .contains(MIXED).contains("id: " + CONFIRMED).contains("id: " + UNDECLARED)
                .doesNotContain(AUDIT).doesNotContain(LOW)
                .doesNotContain(ALL_AUDIT).doesNotContain(ONLY_AUDIT);
        assertThat(stored.getRuleCount()).isEqualTo(2);
        assertThat(stored.getFileCount()).isEqualTo(1);
        assertThat(stored.getName()).isEqualTo("opengrep/opengrep-rules@0a1b2c3d4e5f (python)");
        assertThat(entryOf(id))
                .contains("2 audit rules left out.")
                .contains("1 low-confidence rules left out.")
                .contains("sha256 licence-digest");
    }

    @Test
    @DisplayName("an explicit false is the default")
    void falseIsTheDefault() throws Exception {
        long id = importing(Map.of("includeAuditRules", false, "includeLowConfidenceRules", false));

        assertThat(ruleSets.findById(id).orElseThrow().getRuleCount()).isEqualTo(2);
    }

    @Test
    @DisplayName("each opt-in brings back its own rules and no other, and the name and the entry say which")
    void eachOptInAlone() throws Exception {
        long audit = importing(Map.of("includeAuditRules", true));
        SemgrepRuleSetEntity withAudit = ruleSets.findById(audit).orElseThrow();
        assertThat(withAudit.getFiles()).contains(AUDIT).contains(ONLY_AUDIT).doesNotContain(LOW);
        assertThat(withAudit.getName()).endsWith(" with audit rules");
        assertThat(entryOf(audit)).contains("2 audit rules included on request.").contains("1 low-confidence rules left out.");

        long low = importing(Map.of("includeLowConfidenceRules", true));
        SemgrepRuleSetEntity withLow = ruleSets.findById(low).orElseThrow();
        assertThat(withLow.getFiles()).contains(LOW).doesNotContain(AUDIT).doesNotContain(ALL_AUDIT);
        assertThat(withLow.getName()).endsWith(" with low-confidence rules");

        long both = importing(Map.of("includeAuditRules", true, "includeLowConfidenceRules", true));
        assertThat(ruleSets.findById(both).orElseThrow().getRuleCount()).isEqualTo(5);
        assertThat(ruleSets.findById(both).orElseThrow().getName()).endsWith(" with audit rules, low-confidence rules");
    }

    /**
     * <b>An installation that imported the whole catalogue before keeps it until it re-imports</b>, and
     * the re-import is where the audit rules' issues would close. The activation guard is what makes that
     * a decision rather than an afternoon's surprise.
     */
    @Test
    @DisplayName("re-importing with the defaults goes through the activation guard, which counts the audit rules' issues")
    void reImportingWithTheDefaultsIsGuarded() throws Exception {
        long everything = importing(Map.of("includeAuditRules", true, "includeLowConfidenceRules", true));
        Map<String, Object> accept = new HashMap<>();
        accept.put("acceptLosing", impactOf(everything).path("affectedIssues").asLong());
        mvc.perform(authenticated(post("/api/v1/rule-sets/" + everything + "/activate"), asCiso())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(write(accept)))
                .andExpect(status().isOk());
        openIssueOn(AUDIT);

        long filtered = importing(Map.of());
        assertThat(impactOf(filtered).path("losingIssues")).anySatisfy(rule ->
                assertThat(rule.asText()).isEqualTo(AUDIT));

        mvc.perform(authenticated(post("/api/v1/rule-sets/" + filtered + "/activate"), asCiso()))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.type").value("urn:vectispire:problem:" + RuleSetLosesIssuesException.CAUSE));
        assertThat(ruleSets.findByIsActiveTrue()).map(SemgrepRuleSetEntity::getId).contains(everything);
    }

    private long importing(Map<String, Object> options) throws Exception {
        Map<String, Object> body = new HashMap<>();
        body.put("commit", COMMIT);
        body.put("languages", List.of("python"));
        body.put("licence_sha256", "licence-digest");
        body.putAll(options);
        String answer = mvc.perform(authenticated(post("/api/v1/rule-sets/catalogue"), asCiso())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(write(body)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return json.readTree(answer).path("id").asLong();
    }

    private com.fasterxml.jackson.databind.JsonNode impactOf(long id) throws Exception {
        return json.readTree(mvc.perform(authenticated(get("/api/v1/rule-sets/" + id + "/impact"), asCiso()))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
    }

    private String entryOf(long id) {
        return auditLogs.findAll().stream()
                .filter(entry -> AuditOperation.RULE_SET_UPLOADED.name().equals(entry.getOperationType())
                        && String.valueOf(id).equals(entry.getResourceId()))
                .map(entry -> entry.getDescription())
                .findFirst()
                .orElseThrow();
    }

    private void openIssueOn(String ruleId) {
        IssueEntity issue = new IssueEntity();
        issue.setFingerprint("fp-audit-rule-" + UUID.randomUUID());
        issue.setType("sast");
        issue.setIdentifier(ruleId);
        issue.setState("open");
        issue.setSeverity("LOW");
        issue.setTriageStatus("not_affected");
        issue.setKev(false);
        issue.setFirstSeenAt(Instant.now());
        issue.setLastSeenAt(Instant.now());
        issue.setTimesSeen(1);
        issues.save(issue);
    }

    /** A rule in the upstream's layout; {@code null} leaves the metadata key out altogether. */
    private static String rule(String id, String confidence, String subcategory) {
        StringBuilder rule = new StringBuilder("- id: " + id + "\n  languages: [python]\n  message: m\n"
                + "  severity: WARNING\n  pattern: eval(...)\n");
        if (confidence != null || subcategory != null) {
            rule.append("  metadata:\n    category: security\n");
            if (subcategory != null) {
                rule.append("    subcategory:\n    - ").append(subcategory).append('\n');
            }
            if (confidence != null) {
                rule.append("    confidence: ").append(confidence).append('\n');
            }
        }
        return rule.toString();
    }
}
