package com.asmolabs.vectispire.common.domain.issues;

import java.util.Arrays;
import java.util.Optional;

/**
 * Where a standing triage rule stands ({@code t_triage_rule.state}, decision 0050 §6).
 *
 * <p><b>Only {@link #ACTIVE} decides anything.</b> Every other state applies to no new issue: a rule
 * waiting for its second person, one turned down, one a person stopped or withdrew, one whose review date
 * passed. What happens to the issues a rule already settled is the verb's, not the state's — a retirement
 * leaves them to their own review date, a revocation sends them back to review at once, a lapse brings them
 * back through the issues' own expiry, the same hour.
 *
 * <p>The wire name is the stored value and the one the API serves; a state a later version adds reads as
 * absent here, and a reader treats an unknown state as one that decides nothing.
 */
public enum TriageRuleState {
    /** Proposed, waiting for a second person (four-eyes, or a secret rule whatever the setting). */
    PENDING_APPROVAL("pending_approval"),
    /** Approved — or proposed by somebody who could approve it alone: settles the new issues it matches. */
    ACTIVE("active"),
    /** Stopped by a person: decides nothing new; its issues keep their decision until their own review date. */
    RETIRED("retired"),
    /** Withdrawn by a person: decides nothing new, and its issues went back under review when it was. */
    REVOKED("revoked"),
    /** Its review date passed: decides nothing new; its issues come back through the triage expiry. */
    LAPSED("lapsed"),
    /** Turned down by the approver, or withdrawn by its proposer before anybody approved it. */
    REFUSED("refused");

    private final String wireName;

    TriageRuleState(String wireName) {
        this.wireName = wireName;
    }

    public String wireName() {
        return wireName;
    }

    /** Whether a rule in this state settles the issues a scan creates. One state, so that a new one decides nothing by default. */
    public boolean appliesToNewIssues() {
        return this == ACTIVE;
    }

    public static Optional<TriageRuleState> fromWireName(String value) {
        return Arrays.stream(values()).filter(state -> state.wireName.equals(value)).findFirst();
    }
}
