package com.asmolabs.vectispire.core.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.asmolabs.vectispire.common.domain.access.VisibilityMode;
import com.asmolabs.vectispire.common.domain.audit.AuditOperation;
import com.asmolabs.vectispire.common.domain.issues.TriageOrigin;
import com.asmolabs.vectispire.common.domain.issues.TriageRuleState;
import com.asmolabs.vectispire.common.domain.issues.TriageStatus;
import com.asmolabs.vectispire.common.domain.settings.Setting;
import com.asmolabs.vectispire.common.domain.users.Role;
import com.asmolabs.vectispire.core.access.persistence.UserRepository;
import com.asmolabs.vectispire.core.audit.persistence.AuditLogEntity;
import com.asmolabs.vectispire.core.audit.persistence.AuditLogRepository;
import com.asmolabs.vectispire.core.issues.TriageRuleConflictException;
import com.asmolabs.vectispire.core.issues.TriageRuleService;
import com.asmolabs.vectispire.core.issues.persistence.IssueEntity;
import com.asmolabs.vectispire.core.issues.persistence.IssueRepository;
import com.asmolabs.vectispire.core.issues.persistence.TriageEventEntity;
import com.asmolabs.vectispire.core.issues.persistence.TriageEventRepository;
import com.asmolabs.vectispire.core.issues.persistence.TriageRuleEntity;
import com.asmolabs.vectispire.core.issues.persistence.TriageRuleRepository;
import com.asmolabs.vectispire.core.settings.SettingsService;
import com.asmolabs.vectispire.core.targets.persistence.GitRepositoryRepository;
import com.asmolabs.vectispire.core.targets.persistence.RepositoryEntity;
import com.fasterxml.jackson.databind.JsonNode;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MvcResult;

/**
 * The standing triage rules' routes (decision 0050), through the real filter chain and a real database: who may
 * propose, approve, refuse, retire and revoke, what a scope hidden from the caller answers, and what each gesture
 * leaves on the rule, on its issues and in the audit trail.
 */
@DisplayName("standing triage rules, over HTTP")
class TriageRulesRoutesTest extends ApiTestBase {

    private static final String RULES = "/api/v1/triage-rules";

    @Autowired
    private GitRepositoryRepository repositories;

    @Autowired
    private TriageRuleRepository rules;

    @Autowired
    private IssueRepository issues;

    @Autowired
    private TriageEventRepository history;

    @Autowired
    private AuditLogRepository auditLog;

    @Autowired
    private SettingsService settings;

    @Autowired
    private UserRepository users;

    @Autowired
    private TriageRuleService service;

    @AfterEach
    void restoreSettings() {
        settings.set(Setting.TARGET_VISIBILITY, VisibilityMode.EVERYONE.wireName());
        settings.set(Setting.FOUR_EYES_APPROVAL_REQUIRED, "true");
    }

    @Nested
    @DisplayName("a scope the caller does not see")
    class HiddenScope {

        @Test
        @DisplayName("is not found, on a proposal, a read, a preview and every gesture — in the words of an absent one")
        void answers404() throws Exception {
            long theirs = repository();
            long rule = id(propose(asAdmin(), secretRule(theirs)).andExpect(status().isOk()).andReturn());
            settings.set(Setting.TARGET_VISIBILITY, VisibilityMode.ASSIGNED.wireName());
            String champion = tokenFor("champion-" + System.nanoTime(), Role.SECURITY_CHAMPION, false);

            MvcResult proposal = propose(champion, secretRule(theirs)).andExpect(status().isNotFound()).andReturn();
            assertThat(detailOf(proposal)).isEqualTo("Repository not found.");
            for (var request : List.of(get(RULES + "/" + rule), get(RULES + "/" + rule + "/matches"),
                    post(RULES + "/" + rule + "/approve"), post(RULES + "/" + rule + "/refuse"))) {
                MvcResult refused = mvc.perform(authenticated(request, champion)).andExpect(status().isNotFound()).andReturn();
                assertThat(detailOf(refused)).as(request.toString()).isEqualTo("Triage rule not found.");
            }
            MvcResult absent = mvc.perform(authenticated(get(RULES + "/" + (rule + 10_000)), champion))
                    .andExpect(status().isNotFound()).andReturn();
            assertThat(detailOf(absent)).isEqualTo("Triage rule not found.");
            assertThat(json.readTree(mvc.perform(authenticated(get(RULES), champion)).andExpect(status().isOk())
                    .andReturn().getResponse().getContentAsString())).isEmpty();
            assertThat(rules.findById(rule).orElseThrow().getState()).isEqualTo(TriageRuleState.PENDING_APPROVAL.wireName());
        }

        @Test
        @DisplayName("and one assigned to the caller is theirs to approve")
        void assignedIsVisible() throws Exception {
            long mine = repository();
            long rule = id(propose(asAdmin(), secretRule(mine)).andExpect(status().isOk()).andReturn());
            settings.set(Setting.TARGET_VISIBILITY, VisibilityMode.ASSIGNED.wireName());
            String username = "champion-" + System.nanoTime();
            String champion = tokenFor(username, Role.SECURITY_CHAMPION, false);
            assign(username, mine);

            mvc.perform(authenticated(post(RULES + "/" + rule + "/approve"), champion))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.state").value("active"))
                    .andExpect(jsonPath("$.approvedBy").value(username));
        }
    }

    @Nested
    @DisplayName("who may act")
    class WhoMayAct {

        @Test
        @DisplayName("no integration key, even an administrator's")
        void noApiKey() throws Exception {
            String key = apiKey(asAdmin());
            mvc.perform(get(RULES).header("X-API-Key", key))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.detail").value(Matchers.containsString("does not accept an API key")));
            mvc.perform(post(RULES).header("X-API-Key", key).contentType(MediaType.APPLICATION_JSON)
                            .content(write(secretRule(repository()))))
                    .andExpect(status().isForbidden());
            assertThat(rules.findAll()).isEmpty();
        }

        @Test
        @DisplayName("never the platform governor, which takes no triage decision")
        void notTheGovernor() throws Exception {
            String governor = tokenFor("governor-" + System.nanoTime(), Role.SUPERUSER, false);
            propose(governor, sastRule(repository())).andExpect(status().isForbidden());
            assertThat(rules.findAll()).isEmpty();
        }

        @Test
        @DisplayName("a reader may propose under four-eyes, and the rule waits; an approver's is active at once")
        void fourEyes() throws Exception {
            long target = repository();
            propose(asReader(), sastRule(target)).andExpect(status().isOk())
                    .andExpect(jsonPath("$.state").value("pending_approval"))
                    .andExpect(jsonPath("$.approvedBy").doesNotExist());
            propose(asAdmin(), sastRule(target)).andExpect(status().isOk())
                    .andExpect(jsonPath("$.state").value("active"));

            settings.set(Setting.FOUR_EYES_APPROVAL_REQUIRED, "false");
            propose(asReader(), sastRule(target)).andExpect(status().isOk())
                    .andExpect(jsonPath("$.state").value("active"));
        }

        @Test
        @DisplayName("a secret rule takes two people whatever four-eyes says, and never its proposer as the second")
        void secretsTakeTwo() throws Exception {
            settings.set(Setting.FOUR_EYES_APPROVAL_REQUIRED, "false");
            String proposer = asAdmin();
            long target = repository();
            long rule = id(propose(proposer, secretRule(target)).andExpect(status().isOk())
                    .andExpect(jsonPath("$.state").value("pending_approval")).andReturn());

            MvcResult self = mvc.perform(authenticated(post(RULES + "/" + rule + "/approve"), proposer))
                    .andExpect(status().isBadRequest()).andReturn();
            assertThat(detailOf(self)).contains("approved by somebody else");
            mvc.perform(authenticated(post(RULES + "/" + rule + "/approve"), asReader()))
                    .andExpect(status().isForbidden());

            mvc.perform(authenticated(post(RULES + "/" + rule + "/approve"), asCiso()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.state").value("active"));
            // A second approval finds it active: the state says no, and in its own type.
            mvc.perform(authenticated(post(RULES + "/" + rule + "/approve"), asCiso()))
                    .andExpect(status().isConflict())
                    .andExpect(jsonPath("$.type").value("urn:vectispire:problem:" + TriageRuleConflictException.STATE));
            assertThat(operationsOn(rule)).containsExactly(
                    AuditOperation.TRIAGE_RULE_PROPOSED.wireName(), AuditOperation.TRIAGE_RULE_APPROVED.wireName());
        }

        @Test
        @DisplayName("a waiting rule is refused by an approver or withdrawn by its proposer, and by nobody else")
        void refusing() throws Exception {
            String proposerName = "proposer-" + System.nanoTime();
            String proposer = tokenFor(proposerName, Role.USER, false);
            long target = repository();
            long first = id(propose(proposer, sastRule(target)).andExpect(status().isOk()).andReturn());
            long second = id(propose(proposer, sastRule(target)).andExpect(status().isOk()).andReturn());

            mvc.perform(authenticated(post(RULES + "/" + first + "/refuse"), asReader())).andExpect(status().isForbidden());
            mvc.perform(authenticated(post(RULES + "/" + first + "/refuse"), proposer)
                            .contentType(MediaType.APPLICATION_JSON).content(write(Map.of("reason", "Too wide"))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.state").value("refused"))
                    .andExpect(jsonPath("$.endedBy").value(proposerName))
                    .andExpect(jsonPath("$.endedReason").value("Too wide"));
            mvc.perform(authenticated(post(RULES + "/" + second + "/refuse"), asCiso()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.state").value("refused"));
            // A refused rule is not approved afterwards.
            mvc.perform(authenticated(post(RULES + "/" + second + "/approve"), asCiso()))
                    .andExpect(status().isConflict());
        }
    }

    @Nested
    @DisplayName("what a proposal may say")
    class Terms {

        @Test
        @DisplayName("a secret rule over every directory, past 90 days or without its rule id is refused in words")
        void secretNarrowness() throws Exception {
            long target = repository();
            Map<String, Object> everywhere = new HashMap<>(secretRule(target));
            everywhere.put("path", "**");
            assertThat(detailOf(propose(asAdmin(), everywhere).andExpect(status().isBadRequest()).andReturn()))
                    .contains("directory");
            Map<String, Object> tooLong = new HashMap<>(secretRule(target));
            tooLong.put("expiresAt", Instant.now().plus(Duration.ofDays(91)).toString());
            assertThat(detailOf(propose(asAdmin(), tooLong).andExpect(status().isBadRequest()).andReturn()))
                    .contains("90");
            Map<String, Object> anySecret = new HashMap<>(secretRule(target));
            anySecret.remove("identifier");
            propose(asAdmin(), anySecret).andExpect(status().isBadRequest());
            Map<String, Object> fixed = new HashMap<>(sastRule(target));
            fixed.put("status", "fixed");
            propose(asAdmin(), fixed).andExpect(status().isBadRequest());
            assertThat(rules.findAll()).isEmpty();
        }

        @Test
        @DisplayName("exactly one scope: both, or neither, is refused")
        void oneScope() throws Exception {
            Map<String, Object> neither = new HashMap<>(sastRule(repository()));
            neither.remove("repositoryId");
            assertThat(detailOf(propose(asAdmin(), neither).andExpect(status().isBadRequest()).andReturn()))
                    .contains("exactly one repository or one project");
            Map<String, Object> both = new HashMap<>(sastRule(repository()));
            both.put("projectId", 1);
            propose(asAdmin(), both).andExpect(status().isBadRequest());
        }

        @Test
        @DisplayName("a state filter this version does not know is a 400, never a 500")
        void unknownState() throws Exception {
            mvc.perform(authenticated(get(RULES).param("state", "everything"), asAdmin()))
                    .andExpect(status().isBadRequest());
            mvc.perform(authenticated(get(RULES).param("state", "active"), asAdmin()))
                    .andExpect(status().isOk());
        }
    }

    @Nested
    @DisplayName("ending a rule")
    class Ending {

        @Test
        @DisplayName("retiring keeps what it settled; revoking sends it back under review, an entry naming the rule each")
        void retireThenRevoke() throws Exception {
            long target = repository();
            String adminName = "admin-ending-" + System.nanoTime();
            String admin = tokenFor(adminName, Role.ADMIN, false);
            long rule = id(propose(admin, sastRule(target)).andExpect(status().isOk())
                    .andExpect(jsonPath("$.state").value("active")).andReturn());
            IssueEntity settled = settledBy(rule, target);

            mvc.perform(authenticated(post(RULES + "/" + rule + "/retire"), admin))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.state").value("retired"));
            assertThat(issues.findById(settled.getId()).orElseThrow().getTriageStatus())
                    .as("retiring decides nothing about what the rule settled")
                    .isEqualTo(TriageStatus.WILL_NOT_FIX.wireName());

            mvc.perform(authenticated(post(RULES + "/" + rule + "/revoke"), admin)
                            .contentType(MediaType.APPLICATION_JSON).content(write(Map.of("reason", "Wrong directory"))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.state").value("revoked"));

            IssueEntity back = issues.findById(settled.getId()).orElseThrow();
            assertThat(back.getTriageStatus()).isEqualTo(TriageStatus.UNDER_REVIEW.wireName());
            assertThat(back.getTriageRuleId()).isNull();
            assertThat(back.getTriageExpiresAt()).isNull();
            List<TriageEventEntity> entries = history.findByIssueIdOrderByOccurredAtAscIdAsc(settled.getId());
            assertThat(entries).singleElement().satisfies(entry -> {
                assertThat(entry.getOrigin()).isEqualTo(TriageOrigin.REVIEW.wireName());
                assertThat(entry.getRuleId()).isEqualTo(rule);
                assertThat(entry.getActor()).isEqualTo(adminName);
                assertThat(entry.getFromStatus()).isEqualTo(TriageStatus.WILL_NOT_FIX.wireName());
                assertThat(entry.getToStatus()).isEqualTo(TriageStatus.UNDER_REVIEW.wireName());
            });
            assertThat(auditOn(rule, AuditOperation.TRIAGE_RULE_REVOKED).getDescription()).contains("1 issue back under review");

            // Revoked is the end: nothing retires or revokes it again.
            mvc.perform(authenticated(post(RULES + "/" + rule + "/revoke"), admin)).andExpect(status().isConflict());
        }

        @Test
        @DisplayName("revoking leaves alone an issue a person decided since")
        void revokeLeavesAPersonsDecision() throws Exception {
            long target = repository();
            long rule = id(propose(asAdmin(), sastRule(target)).andExpect(status().isOk()).andReturn());
            IssueEntity settled = settledBy(rule, target);
            // A person's later decision clears the rule's id: the decision is theirs now.
            mvc.perform(authenticated(post("/api/v1/issues/" + settled.getId() + "/triage"), asAdmin())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(write(Map.of("status", "affected", "comment", "Looked at it"))))
                    .andExpect(status().isOk());

            mvc.perform(authenticated(post(RULES + "/" + rule + "/revoke"), asAdmin())).andExpect(status().isOk());

            assertThat(issues.findById(settled.getId()).orElseThrow().getTriageStatus())
                    .isEqualTo(TriageStatus.AFFECTED.wireName());
        }

        @Test
        @DisplayName("a rule past its review date lapses at the maintenance turn, decided by nobody")
        void lapse() throws Exception {
            long target = repository();
            long rule = id(propose(asAdmin(), sastRule(target)).andExpect(status().isOk()).andReturn());
            long waiting = id(propose(asReader(), sastRule(target)).andExpect(status().isOk()).andReturn());
            long standing = id(propose(asAdmin(), sastRule(target)).andExpect(status().isOk()).andReturn());
            for (long due : List.of(rule, waiting)) {
                TriageRuleEntity row = rules.findById(due).orElseThrow();
                row.setExpiresAt(Instant.now().minusSeconds(60));
                rules.save(row);
            }

            assertThat(service.lapseDue()).containsExactlyInAnyOrder(rule, waiting);

            TriageRuleEntity lapsed = rules.findById(rule).orElseThrow();
            assertThat(lapsed.getState()).isEqualTo(TriageRuleState.LAPSED.wireName());
            assertThat(lapsed.getEndedBy()).isNull();
            assertThat(rules.findById(waiting).orElseThrow().getState()).isEqualTo(TriageRuleState.LAPSED.wireName());
            assertThat(rules.findById(standing).orElseThrow().getState()).isEqualTo(TriageRuleState.ACTIVE.wireName());
            assertThat(auditOn(rule, AuditOperation.TRIAGE_RULE_LAPSED).getUserId()).isNull();
            assertThat(service.lapseDue()).as("once").isEmpty();
        }
    }

    @Test
    @DisplayName("the preview lists the open issues under review the rule would have matched, and decides none")
    void preview() throws Exception {
        long target = repository();
        long rule = id(propose(asAdmin(), sastRule(target)).andExpect(status().isOk()).andReturn());
        IssueEntity covered = issue(target, "sast", "src/test/a/Fixture.java", TriageStatus.UNDER_REVIEW);
        issue(target, "sast", "src/main/App.java", TriageStatus.UNDER_REVIEW);
        issue(target, "sast", "src/test/b/Other.java", TriageStatus.AFFECTED);
        issue(target, "iac", "src/test/main.tf", TriageStatus.UNDER_REVIEW);

        JsonNode matches = json.readTree(mvc.perform(authenticated(get(RULES + "/" + rule + "/matches"), asAdmin()))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());

        assertThat(matches.path("truncated").asBoolean()).isFalse();
        assertThat(matches.path("issues")).extracting(node -> node.path("id").asLong()).containsExactly(covered.getId());
        assertThat(issues.findById(covered.getId()).orElseThrow().getTriageStatus())
                .isEqualTo(TriageStatus.UNDER_REVIEW.wireName());
    }

    @Test
    @DisplayName("the exceptions register lists the rule with its count, and each issue it settled names it")
    void register() throws Exception {
        long target = repository();
        long rule = id(propose(asAdmin(), sastRule(target)).andExpect(status().isOk()).andReturn());
        IssueEntity settled = settledBy(rule, target);
        long waiting = id(propose(asReader(), sastRule(target)).andExpect(status().isOk()).andReturn());

        JsonNode register = json.readTree(mvc.perform(authenticated(get("/api/v1/exceptions"), asAdmin()))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());

        JsonNode listed = null;
        for (JsonNode one : register.path("rules")) {
            if (one.path("rule_id").asLong() == rule) {
                listed = one;
            }
        }
        assertThat(listed).as("the active rule").isNotNull();
        assertThat(listed.path("issues").asLong()).isEqualTo(1);
        assertThat(register.path("rules")).extracting(node -> node.path("rule_id").asLong()).contains(waiting);
        assertThat(register.path("entries")).filteredOn(node -> node.path("issue_id").asLong() == settled.getId())
                .singleElement()
                .satisfies(entry -> assertThat(entry.path("rule_id").asLong()).isEqualTo(rule));
    }

    // ------------------------------------------------------------------ helpers

    private org.springframework.test.web.servlet.ResultActions propose(String token, Map<String, Object> body)
            throws Exception {
        return mvc.perform(authenticated(post(RULES), token)
                .contentType(MediaType.APPLICATION_JSON)
                .content(write(body)));
    }

    private static Map<String, Object> secretRule(long repositoryId) {
        return Map.of(
                "type", "secret",
                "identifier", "generic-api-key",
                "path", "src/test/**",
                "status", "not_affected",
                "justification", "component_not_present",
                "comment", "Placeholders the tests write",
                "expiresAt", Instant.now().plus(Duration.ofDays(60)).toString(),
                "repositoryId", repositoryId);
    }

    private static Map<String, Object> sastRule(long repositoryId) {
        return Map.of(
                "type", "sast",
                "path", "src/test/**",
                "status", "will_not_fix",
                "comment", "Test code, never deployed",
                "expiresAt", Instant.now().plus(Duration.ofDays(200)).toString(),
                "repositoryId", repositoryId);
    }

    private long id(MvcResult result) throws Exception {
        return json.readTree(result.getResponse().getContentAsString()).path("id").asLong();
    }

    private long repository() {
        RepositoryEntity repository = new RepositoryEntity();
        repository.setUrl("https://example.invalid/app-" + System.nanoTime() + ".git");
        repository.setBranch("main");
        return repositories.save(repository).getId();
    }

    private void assign(String username, long repositoryId) throws Exception {
        long userId = users.findByUsername(username).orElseThrow().getId();
        mvc.perform(authenticated(put("/api/v1/users/" + userId + "/targets"), asAdmin())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(write(List.of(Map.of("kind", "repository", "id", repositoryId)))))
                .andExpect(status().isOk());
    }

    private String apiKey(String owner) throws Exception {
        String response = mvc.perform(authenticated(post("/api/v1/api-keys"), owner)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(write(Map.of("name", "pipeline-" + System.nanoTime(), "scopes", List.of("read", "scan")))))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return json.readTree(response).get("secret").asText();
    }

    /** An issue as the sync leaves one a rule settled — the rule's decision, its id, its review date. */
    private IssueEntity settledBy(long ruleId, long repositoryId) {
        TriageRuleEntity rule = rules.findById(ruleId).orElseThrow();
        IssueEntity issue = issue(repositoryId, "sast", "src/test/Fixture.java", TriageStatus.WILL_NOT_FIX);
        issue.setTriageComment(rule.getComment());
        issue.setTriageExpiresAt(rule.getExpiresAt());
        issue.setTriagedAt(Instant.now());
        issue.setTriageRuleId(ruleId);
        return issues.save(issue);
    }

    private IssueEntity issue(long repositoryId, String type, String path, TriageStatus triage) {
        IssueEntity issue = new IssueEntity();
        issue.setFingerprint("fp-" + System.nanoTime());
        issue.setIdentifier("java.lang.security.audit.weak-random");
        issue.setType(type);
        issue.setSeverity("medium");
        issue.setSource("semgrep");
        issue.setState("open");
        issue.setTriageStatus(triage.wireName());
        issue.setRepoId(repositoryId);
        issue.setFilePath(path);
        issue.setLine(3);
        issue.setFirstSeenAt(Instant.now());
        issue.setLastSeenAt(Instant.now());
        return issues.save(issue);
    }

    private List<String> operationsOn(long rule) {
        return auditLog.findAll().stream()
                .filter(entry -> String.valueOf(rule).equals(entry.getResourceId()))
                .filter(entry -> entry.getOperationType().startsWith("TRIAGE_RULE_"))
                .sorted(java.util.Comparator.comparing(AuditLogEntity::getTimestamp))
                .map(AuditLogEntity::getOperationType)
                .toList();
    }

    private AuditLogEntity auditOn(long rule, AuditOperation operation) {
        return auditLog.findAll().stream()
                .filter(entry -> String.valueOf(rule).equals(entry.getResourceId()))
                .filter(entry -> operation.wireName().equals(entry.getOperationType()))
                .findFirst()
                .orElseThrow();
    }
}
