package com.asmolabs.vectispire.core.issues;

import com.asmolabs.vectispire.common.domain.errors.ConflictException;

/**
 * A gesture on a standing triage rule refused for the state the rule is in (decision 0050 §6): 409, with the
 * type {@code urn:vectispire:problem:} and one of two causes — the rule is not in a state the gesture applies to
 * ({@link #STATE}), or somebody else's gesture on it committed first ({@link #CHANGED_MEANWHILE}).
 */
public final class TriageRuleConflictException extends ConflictException {

    /** Approving what is not waiting, retiring what is not active, revoking what nothing carries any more. */
    public static final String STATE = "triage-rule-state";

    /** An approval and a refusal of one rule, say, at the same moment: the second is refused, never applied. */
    public static final String CHANGED_MEANWHILE = "triage-rule-changed-meanwhile";

    TriageRuleConflictException(String message, String cause) {
        super(message, cause);
    }
}
