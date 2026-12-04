package com.asmolabs.vectispire.core.issues.persistence;

/** How many issues carry a standing triage rule's decision now — what the exceptions register counts per rule. */
public interface RuleIssueCount {

    Long getRuleId();

    long getIssues();
}
