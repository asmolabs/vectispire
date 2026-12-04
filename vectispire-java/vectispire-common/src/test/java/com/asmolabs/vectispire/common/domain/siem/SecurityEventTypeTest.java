package com.asmolabs.vectispire.common.domain.siem;

import static org.assertj.core.api.Assertions.assertThat;

import com.asmolabs.vectispire.common.domain.audit.AuditOperation;
import com.asmolabs.vectispire.common.domain.issues.Severity;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

@DisplayName("the SIEM event catalogue")
class SecurityEventTypeTest {

    @Test
    @DisplayName("the signature identifiers are the contract a SOC's rules are written against")
    void signatureIdentifiersAreFrozen() {
        // Changing one of these silently disarms every correlation rule written against it, in
        // somebody else's SIEM. A change here has to be a decision, made in this file on purpose.
        Map<String, String> expected = new LinkedHashMap<>();
        expected.put("CRITICAL_KEV_DETECTED", "VECTI-SEC-002");
        expected.put("SECURITY_GATE_FAILED", "VECTI-SEC-003");
        expected.put("TRIAGE_SETTLED", "VECTI-SEC-005");
        expected.put("MFA_BACKUP_CODE_USED", "VECTI-SEC-006");
        expected.put("SIGN_IN_THROTTLED", "VECTI-SEC-007");
        expected.put("MFA_FAILURE_CEILING", "VECTI-SEC-008");
        expected.put("BEARER_TOKEN_THROTTLED", "VECTI-SEC-009");
        expected.put("ACCOUNT_CHANGED", "VECTI-SEC-010");
        expected.put("ACCESS_GRANT_CHANGED", "VECTI-SEC-011");
        expected.put("API_KEY_ISSUED", "VECTI-SEC-012");
        expected.put("API_KEY_REVOKED", "VECTI-SEC-013");
        expected.put("AGENT_CHANGED", "VECTI-SEC-014");
        expected.put("AGENT_RESULT_REFUSED", "VECTI-SEC-015");
        expected.put("TRIAGE_APPROVED", "VECTI-SEC-016");
        expected.put("TRIAGE_REFUSED", "VECTI-SEC-017");
        expected.put("AUDIT_CHAIN_BROKEN", "VECTI-SEC-018");
        expected.put("SECURITY_SETTING_CHANGED", "VECTI-SEC-019");
        expected.put("AGENT_SEALING_KEY_REFUSED", "VECTI-SEC-020");
        expected.put("PLUGIN_CHANGED", "VECTI-SEC-021");
        expected.put("SARIF_SOURCE_CHANGED", "VECTI-SEC-022");
        expected.put("SARIF_IMPORT_REFUSED", "VECTI-SEC-023");
        expected.put("CHECKLIST_TEMPLATE_CHANGED", "VECTI-SEC-024");
        expected.put("CHECKLIST_SIGNED_OFF", "VECTI-SEC-025");
        expected.put("CHECKLIST_SIGN_OFF_REFUSED", "VECTI-SEC-026");
        expected.put("REPORT_IMPORT_REFUSED", "VECTI-SEC-027");
        expected.put("SIEM_EXPORT_STOPPED", "VECTI-SEC-028");
        expected.put("SECRET_LEAK_DETECTED", "VECTI-SEC-029");
        expected.put("SLA_BREACHED", "VECTI-SEC-030");
        expected.put("REPORT_PLUGIN_CHANGED", "VECTI-SEC-031");
        expected.put("PROJECT_EXPORTED", "VECTI-SEC-032");
        expected.put("REPORT_PLUGIN_REFUSED", "VECTI-SEC-033");
        expected.put("FORGE_CONNECTION_CHANGED", "VECTI-SEC-034");
        expected.put("FORGE_IMPORT_APPLIED", "VECTI-SEC-035");
        expected.put("FORGE_CONNECTION_REFUSED", "VECTI-SEC-036");
        expected.put("TRACKER_CONTRADICTS_TRIAGE", "VECTI-SEC-037");
        expected.put("INTEGRATION_TOKEN_EXPIRING", "VECTI-SEC-038");
        expected.put("INTEGRATION_TOKEN_STOPPED", "VECTI-SEC-039");
        expected.put("INTEGRATION_TOKEN_RESTORED", "VECTI-SEC-040");
        expected.put("SCAN_EVIDENCE_EXPORTED", "VECTI-SEC-041");
        expected.put("TRIAGE_RULE_ACTIVATED", "VECTI-SEC-042");
        expected.put("TRIAGE_RULE_ENDED", "VECTI-SEC-043");
        expected.put("PING_TEST", "VECTI-SEC-999");

        Map<String, String> actual = Arrays.stream(SecurityEventType.values())
                .collect(Collectors.toMap(Enum::name, SecurityEventType::signatureId, (a, b) -> a, LinkedHashMap::new));
        assertThat(actual).containsExactlyEntriesOf(expected);
    }

    @Test
    @DisplayName("033 is the report plugins' refusal, signalled by REPORT_REFUSED alone (decision 0035 §4)")
    void reportPluginRefusalIsThirtyThree() {
        // Reserved on 2026-10-03 for the refusals of report plugins; emitted since lot R3. A failed run for an
        // ordinary reason is audited, not signalled — work going wrong, not a security event.
        assertThat(SecurityEventType.signalledBy(AuditOperation.REPORT_REFUSED)).contains(SecurityEventType.REPORT_PLUGIN_REFUSED);
        assertThat(SecurityEventType.REPORT_PLUGIN_REFUSED.cefSeverity()).isEqualTo(6);
        assertThat(SecurityEventType.signalledBy(AuditOperation.REPORT_FAILED)).isEmpty();
        assertThat(SecurityEventType.signalledBy(AuditOperation.REPORT_REQUESTED)).isEmpty();
        assertThat(SecurityEventType.signalledBy(AuditOperation.REPORT_PRODUCED)).isEmpty();
    }

    @Test
    @DisplayName("035 is the import from a forge, named by its writer and only when it created something (decision 0037 §5)")
    void forgeImportIsThirtyFive() {
        // Reserved on 2026-10-03 for the import of repositories from a forge and emitted by lot D6, once per import.
        // Not by operation: a replay that created nothing is audited FORGE_IMPORT_APPLIED and is no event.
        assertThat(SecurityEventType.FORGE_IMPORT_APPLIED.signatureId()).isEqualTo("VECTI-SEC-035");
        assertThat(SecurityEventType.FORGE_IMPORT_APPLIED.cefSeverity()).isEqualTo(5);
        assertThat(SecurityEventType.FORGE_IMPORT_APPLIED.outcome()).isEqualTo(SecurityEventType.Outcome.SUCCESS);
        assertThat(SecurityEventType.signalledBy(AuditOperation.FORGE_IMPORT_APPLIED)).isEmpty();
    }

    @Test
    @DisplayName("038 to 040 are an integration token's change of state, each signalled by its own operation")
    void integrationTokenStates() {
        // Emitted since 0.11.1, once per change of a tracker token's or a forge connection's state: "stopped" at the
        // factory minimum, "expires soon" below it, "works again" informational.
        assertThat(SecurityEventType.signalledBy(AuditOperation.INTEGRATION_TOKEN_EXPIRING))
                .contains(SecurityEventType.INTEGRATION_TOKEN_EXPIRING);
        assertThat(SecurityEventType.signalledBy(AuditOperation.INTEGRATION_TOKEN_STOPPED))
                .contains(SecurityEventType.INTEGRATION_TOKEN_STOPPED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.INTEGRATION_TOKEN_RESTORED))
                .contains(SecurityEventType.INTEGRATION_TOKEN_RESTORED);
        assertThat(SecurityEventType.INTEGRATION_TOKEN_EXPIRING.cefSeverity()).isEqualTo(4);
        assertThat(SecurityEventType.INTEGRATION_TOKEN_STOPPED.cefSeverity()).isEqualTo(7);
        assertThat(SecurityEventType.INTEGRATION_TOKEN_RESTORED.cefSeverity()).isEqualTo(2);
        assertThat(SecurityEventType.INTEGRATION_TOKEN_STOPPED.outcome()).isEqualTo(SecurityEventType.Outcome.FAILURE);
    }

    @Test
    @DisplayName("041 is a scan's evidence bundle leaving, signalled by its operation alone (decision 0049 §4)")
    void scanEvidenceIsFortyOne() {
        assertThat(SecurityEventType.signalledBy(AuditOperation.SCAN_EVIDENCE_EXPORTED))
                .contains(SecurityEventType.SCAN_EVIDENCE_EXPORTED);
        assertThat(SecurityEventType.SCAN_EVIDENCE_EXPORTED.cefSeverity()).isEqualTo(4);
        assertThat(SecurityEventType.SCAN_EVIDENCE_EXPORTED.outcome()).isEqualTo(SecurityEventType.Outcome.SUCCESS);
    }

    @Test
    @DisplayName("042 and 043 are a standing triage rule starting and stopping (decision 0050 §4)")
    void standingTriageRulesAreFortyTwoAndThree() {
        // A rule that settles on its own is worth a line in the SIEM when it starts deciding and when it stops; a
        // proposal, a refusal and a lapse change nothing a scan decides, and each application is TRIAGE_SETTLED.
        assertThat(SecurityEventType.signalledBy(AuditOperation.TRIAGE_RULE_APPROVED))
                .contains(SecurityEventType.TRIAGE_RULE_ACTIVATED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.TRIAGE_RULE_RETIRED))
                .contains(SecurityEventType.TRIAGE_RULE_ENDED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.TRIAGE_RULE_REVOKED))
                .contains(SecurityEventType.TRIAGE_RULE_ENDED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.TRIAGE_RULE_PROPOSED)).isEmpty();
        assertThat(SecurityEventType.signalledBy(AuditOperation.TRIAGE_RULE_REFUSED)).isEmpty();
        assertThat(SecurityEventType.signalledBy(AuditOperation.TRIAGE_RULE_LAPSED)).isEmpty();
        assertThat(SecurityEventType.signalledBy(AuditOperation.TRIAGE_RULE_APPLIED)).isEmpty();
        assertThat(SecurityEventType.TRIAGE_RULE_ACTIVATED.cefSeverity()).isEqualTo(6);
        assertThat(SecurityEventType.TRIAGE_RULE_ENDED.cefSeverity()).isEqualTo(4);
    }

    @Test
    @DisplayName("no identifier is used twice, and the two retired ones are never reused")
    void identifiersAreUniqueAndRetiredOnesStayRetired() {
        assertThat(Arrays.stream(SecurityEventType.values()).map(SecurityEventType::signatureId))
                .doesNotHaveDuplicates()
                .doesNotContain("VECTI-SEC-001", "VECTI-SEC-004");
    }

    @Test
    @DisplayName("every severity is a CEF severity")
    void severitiesAreInRange() {
        assertThat(SecurityEventType.values()).allSatisfy(type -> assertThat(type.cefSeverity()).isBetween(0, 10));
    }

    @ParameterizedTest(name = "{0} → {1}")
    @CsvSource({"CRITICAL, 8", "HIGH, 7", "MEDIUM, 5", "LOW, 3", "NEGLIGIBLE, 3", "UNKNOWN, 3"})
    @DisplayName("an issue's severity as an event's CEF severity")
    void issueSeverities(Severity issue, int cef) {
        assertThat(SecurityEventType.cefSeverityOf(issue)).isEqualTo(cef);
    }

    @Test
    @DisplayName("only the deadline breach follows its issue's severity")
    void onlyTheBreachFollowsTheIssue() {
        assertThat(Arrays.stream(SecurityEventType.values()).filter(SecurityEventType::followsIssueSeverity))
                .containsExactly(SecurityEventType.SLA_BREACHED);
    }

    @Test
    @DisplayName("the unambiguous audit operations signal their event on their own")
    void operationsThatSignal() {
        assertThat(SecurityEventType.signalledBy(AuditOperation.API_KEY_CREATED)).contains(SecurityEventType.API_KEY_ISSUED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.API_KEY_DELETED)).contains(SecurityEventType.API_KEY_REVOKED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.TEAM_ACCESS_CHANGED))
                .contains(SecurityEventType.ACCESS_GRANT_CHANGED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.USER_UPDATED)).contains(SecurityEventType.ACCOUNT_CHANGED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.PROJECT_REPOSITORIES_CHANGED))
                .contains(SecurityEventType.ACCESS_GRANT_CHANGED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.PROJECT_CONTAINERS_CHANGED))
                .contains(SecurityEventType.ACCESS_GRANT_CHANGED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.PROJECT_UPDATED)).isEmpty();
        assertThat(SecurityEventType.signalledBy(AuditOperation.AGENT_UPDATED)).contains(SecurityEventType.AGENT_CHANGED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.AGENT_SIGNING_KEY_PINNED))
                .contains(SecurityEventType.AGENT_CHANGED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.AGENT_SEALING_KEY_RESET))
                .contains(SecurityEventType.AGENT_CHANGED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.AGENT_SEALING_KEY_REFUSED))
                .contains(SecurityEventType.AGENT_SEALING_KEY_REFUSED);
        // A rotation happens at every start of every agent: routine, not an event for a SOC.
        assertThat(SecurityEventType.signalledBy(AuditOperation.AGENT_SEALING_KEY_ACCEPTED)).isEmpty();
        assertThat(SecurityEventType.signalledBy(AuditOperation.GATE_POLICY_UPDATED))
                .contains(SecurityEventType.SECURITY_SETTING_CHANGED);
        // An integration switched either way changes what the installation may reach (decision 0040 §4).
        assertThat(SecurityEventType.signalledBy(AuditOperation.INTEGRATION_ENABLED_CHANGED))
                .contains(SecurityEventType.SECURITY_SETTING_CHANGED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.PLUGIN_REGISTERED)).contains(SecurityEventType.PLUGIN_CHANGED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.PLUGIN_ACTIVATED)).contains(SecurityEventType.PLUGIN_CHANGED);
        // Running a plugin nobody vouched for is a change to what reads the source, like the others.
        assertThat(SecurityEventType.signalledBy(AuditOperation.PLUGIN_SIGNATURE_WAIVED)).contains(SecurityEventType.PLUGIN_CHANGED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.PLUGIN_SIGNATURE_WAIVER_REVOKED))
                .contains(SecurityEventType.PLUGIN_CHANGED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.SARIF_SOURCE_CHANGED))
                .contains(SecurityEventType.SARIF_SOURCE_CHANGED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.SARIF_IMPORT_REFUSED))
                .contains(SecurityEventType.SARIF_IMPORT_REFUSED);
        // A project's whole state leaving the platform is what a SOC wants to see, every time (decision 0035).
        assertThat(SecurityEventType.signalledBy(AuditOperation.PROJECT_EXPORTED))
                .contains(SecurityEventType.PROJECT_EXPORTED);
        // Every gesture on the report plugins' registry: code gaining or losing a project's whole state, or
        // the right to produce documents under the installation's key (decision 0035 §4).
        for (AuditOperation operation : List.of(AuditOperation.REPORT_PLUGIN_REGISTERED,
                AuditOperation.REPORT_PLUGIN_UPDATED, AuditOperation.REPORT_PLUGIN_APPROVED,
                AuditOperation.REPORT_PLUGIN_ENABLED_CHANGED, AuditOperation.REPORT_PLUGIN_ACTIVATED,
                AuditOperation.REPORT_PLUGIN_DEACTIVATED, AuditOperation.REPORT_PLUGIN_WITHDRAWN)) {
            assertThat(SecurityEventType.signalledBy(operation)).as(operation.name())
                    .contains(SecurityEventType.REPORT_PLUGIN_CHANGED);
        }
        // A forge connection refused for its address or its scopes is how an SSRF or a harvesting attempt
        // through the form shows itself (decision 0037 §2).
        assertThat(SecurityEventType.signalledBy(AuditOperation.FORGE_CONNECTION_REFUSED))
                .contains(SecurityEventType.FORGE_CONNECTION_REFUSED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.TRIAGE_CONTRADICTED_BY_TRACKER))
                .contains(SecurityEventType.TRACKER_CONTRADICTS_TRIAGE);
        // A pipeline's upload is as frequent as its builds: the entry, not an event.
        assertThat(SecurityEventType.signalledBy(AuditOperation.SARIF_IMPORTED)).isEmpty();
        assertThat(SecurityEventType.signalledBy(AuditOperation.REPORT_IMPORT_REFUSED))
                .contains(SecurityEventType.REPORT_IMPORT_REFUSED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.COVERAGE_IMPORTED)).isEmpty();
        assertThat(SecurityEventType.signalledBy(AuditOperation.TEST_REPORT_IMPORTED)).isEmpty();
        // What every project attests to changes when a version is published (decision 0032 §9).
        assertThat(SecurityEventType.signalledBy(AuditOperation.CHECKLIST_TEMPLATE_PUBLISHED))
                .contains(SecurityEventType.CHECKLIST_TEMPLATE_CHANGED);
        // A draft being written changes nothing any project attests to.
        assertThat(SecurityEventType.signalledBy(AuditOperation.CHECKLIST_TEMPLATE_IMPORTED)).isEmpty();
        assertThat(SecurityEventType.signalledBy(AuditOperation.CHECKLIST_TEMPLATE_LAYOUT_CONFIRMED)).isEmpty();
        assertThat(SecurityEventType.signalledBy(AuditOperation.CHECKLIST_TEMPLATE_ITEMS_PAIRED)).isEmpty();
        assertThat(SecurityEventType.signalledBy(AuditOperation.CHECKLIST_TEMPLATE_DERIVED)).isEmpty();
        // A release attestation given, and one refused or sent back (decision 0032 §9).
        assertThat(SecurityEventType.signalledBy(AuditOperation.CHECKLIST_SIGNED_OFF))
                .contains(SecurityEventType.CHECKLIST_SIGNED_OFF);
        assertThat(SecurityEventType.signalledBy(AuditOperation.CHECKLIST_SIGN_OFF_REFUSED))
                .contains(SecurityEventType.CHECKLIST_SIGN_OFF_REFUSED);
        assertThat(SecurityEventType.signalledBy(AuditOperation.CHECKLIST_RETURNED))
                .contains(SecurityEventType.CHECKLIST_SIGN_OFF_REFUSED);
        // Filling a checklist is work, not a security event.
        for (AuditOperation work : java.util.List.of(AuditOperation.CHECKLIST_OPENED,
                AuditOperation.CHECKLIST_MOVED_TO_VERSION, AuditOperation.CHECKLIST_ANSWERED,
                AuditOperation.CHECKLIST_EVIDENCE_ADDED, AuditOperation.CHECKLIST_EVIDENCE_WITHDRAWN,
                AuditOperation.CHECKLIST_SUBMITTED, AuditOperation.CHECKLIST_REOPENED)) {
            assertThat(SecurityEventType.signalledBy(work)).as(work.name()).isEmpty();
        }
    }

    @Test
    @DisplayName("the ambiguous ones signal nothing by themselves: their writers name the event")
    void ambiguousOperationsDoNotSignal() {
        // LOGIN_BLOCKED is also "password sign-in is disabled"; SETTING_UPDATED is also a branch
        // name; ISSUE_TRIAGED is also a ticket link. Mapped by operation, each would flood a SOC.
        assertThat(SecurityEventType.signalledBy(AuditOperation.LOGIN_BLOCKED)).isEmpty();
        assertThat(SecurityEventType.signalledBy(AuditOperation.SETTING_UPDATED)).isEmpty();
        assertThat(SecurityEventType.signalledBy(AuditOperation.ISSUE_TRIAGED)).isEmpty();
        assertThat(SecurityEventType.signalledBy(AuditOperation.ACCESS_DENIED)).isEmpty();
        assertThat(SecurityEventType.signalledBy(AuditOperation.LOGIN_SUCCESS)).isEmpty();
        // A published version retired is VECTI-SEC-024, a draft set aside is nothing: the writer names it.
        assertThat(SecurityEventType.signalledBy(AuditOperation.CHECKLIST_TEMPLATE_RETIRED)).isEmpty();
        // A forge connection renamed is not an event; created, given a new token or trust, or deleted is
        // VECTI-SEC-034, named by its writer.
        assertThat(SecurityEventType.signalledBy(AuditOperation.FORGE_CONNECTION_CHANGED)).isEmpty();
        assertThat(SecurityEventType.signalledBy(null)).isEmpty();
    }
}
