package com.asmolabs.vectispire.core.issues.persistence;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

/**
 * The standing triage rules (decision 0050). No delete: a rule is never removed, so that every history entry
 * naming one keeps something to name.
 *
 * <p><b>Two lookups by scope rather than one taking either id.</b> A query comparing a column with a parameter
 * that may be null runs on MySQL and fails on PostgreSQL ({@code GateVerdictRepository.pageAfter}); the sync asks
 * for a target's repository rules and its project's rules, each by a value it has.
 */
public interface TriageRuleRepository extends JpaRepository<TriageRuleEntity, Long> {

    /** A repository's rules in one state, oldest first — the order in which the oldest of several applies. */
    List<TriageRuleEntity> findByStateAndRepositoryIdOrderByIdAsc(String state, Long repositoryId);

    /** A project's rules in one state, oldest first. */
    List<TriageRuleEntity> findByStateAndProjectIdOrderByIdAsc(String state, Long projectId);

    /** The rules in these states whose review date has come: what the hourly turn marks lapsed. */
    List<TriageRuleEntity> findByStateInAndExpiresAtLessThanEqual(Collection<String> states, Instant asOf);

    /** Every rule, newest first: the list a screen reads, narrowed to the caller's visibility by the service. */
    List<TriageRuleEntity> findAllByOrderByIdDesc();
}
