package com.asmolabs.vectispire.core.issues;

import com.asmolabs.vectispire.core.issues.persistence.TriageRuleEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import java.time.Instant;

/**
 * A standing triage rule as it crosses the API (decision 0050): the row's fields, and none of the row —
 * {@code EntityViewsTest} fails when the entity gains a property this does not carry.
 *
 * <p>The proposer's account id stays out: the approver's independence reads it, a reader is shown the name.
 */
public record TriageRuleView(
        Long id,
        @Schema(description = "pending_approval, active, retired, revoked, lapsed or refused. Only active settles "
                + "the new issues it matches; an unknown value decides nothing.")
                String state,
        @Schema(description = "The finding type the rule covers: secret, sast, iac, vulnerability…")
                String findingType,
        @Schema(types = {"string", "null"}, description = "The scanner's rule id, matched exactly. Null when the rule "
                + "covers every identifier of its type, which a secret rule never does.")
                String identifier,
        @Schema(description = "A glob over the repository-relative path: **, * and ? and literal segments. A finding "
                + "with no path is matched only by ** alone.")
                String pathGlob,
        @Schema(types = {"string", "null"}, description = "The tool key of a plugin's or an import's finding "
                + "(plugin:<id>, import:<source>/<tool>); null for every other type.")
                String tool,
        @Schema(types = {"integer", "null"}, format = "int64", description = "The repository the rule covers; null "
                + "when it covers a project. Exactly one of repositoryId and projectId is set.")
                Long repositoryId,
        @Schema(types = {"integer", "null"}, format = "int64", description = "The project the rule covers — every "
                + "repository and image filed in it when a scan creates an issue; null when it covers a repository.")
                Long projectId,
        @Schema(description = "The settling status the rule writes: not_affected or will_not_fix.")
                String status,
        @Schema(types = {"string", "null"}, description = "The VEX justification, with not_affected; null with "
                + "will_not_fix.")
                String justification,
        String comment,
        @Schema(description = "The rule's review date, which each issue it settles takes as its own: the rule "
                + "lapses then and its issues come back under review.")
                Instant expiresAt,
        String proposedBy,
        Instant proposedAt,
        @Schema(types = {"string", "null"}, description = "Who made the rule active — its second person, or its "
                + "proposer where one person could. Null while it waits, and on a rule refused.")
                String approvedBy,
        @Schema(types = {"string", "null"}, format = "date-time", description = "Null while the rule waits, and on a "
                + "rule refused.")
                Instant approvedAt,
        @Schema(types = {"string", "null"}, description = "Who refused, retired or revoked the rule. Null while it "
                + "stands, and on a lapse, which nobody decided.")
                String endedBy,
        @Schema(types = {"string", "null"}, format = "date-time", description = "When the rule stopped applying, or was "
                + "refused. Null while it stands or waits.")
                Instant endedAt,
        @Schema(types = {"string", "null"}, description = "Why, in the words of whoever ended it; on a lapse, that "
                + "its review date passed. Null while it stands, and when nobody gave a reason.")
                String endedReason) {

    public static TriageRuleView of(TriageRuleEntity rule) {
        return new TriageRuleView(
                rule.getId(),
                rule.getState(),
                rule.getFindingType(),
                rule.getIdentifier(),
                rule.getPathGlob(),
                rule.getTool(),
                rule.getRepositoryId(),
                rule.getProjectId(),
                rule.getStatus(),
                rule.getJustification(),
                rule.getComment(),
                rule.getExpiresAt(),
                rule.getProposedBy(),
                rule.getProposedAt(),
                rule.getApprovedBy(),
                rule.getApprovedAt(),
                rule.getEndedBy(),
                rule.getEndedAt(),
                rule.getEndedReason());
    }
}
