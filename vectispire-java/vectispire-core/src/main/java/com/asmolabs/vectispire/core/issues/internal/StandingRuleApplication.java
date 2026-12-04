package com.asmolabs.vectispire.core.issues.internal;

import com.asmolabs.vectispire.common.domain.issues.FindingType;
import com.asmolabs.vectispire.common.domain.issues.PathGlob;
import com.asmolabs.vectispire.common.domain.issues.TriageOrigin;
import com.asmolabs.vectispire.common.domain.issues.TriageRuleState;
import com.asmolabs.vectispire.common.domain.issues.TriageRuleTerms;
import com.asmolabs.vectispire.common.domain.issues.TriageStatus;
import com.asmolabs.vectispire.common.domain.siem.CefEvent;
import com.asmolabs.vectispire.common.domain.siem.SecurityEventRaised;
import com.asmolabs.vectispire.common.domain.siem.SecurityEventType;
import com.asmolabs.vectispire.common.domain.targets.ScanTarget;
import com.asmolabs.vectispire.core.issues.persistence.IssueEntity;
import com.asmolabs.vectispire.core.issues.persistence.IssueRepository;
import com.asmolabs.vectispire.core.issues.persistence.TriageEventEntity;
import com.asmolabs.vectispire.core.issues.persistence.TriageEventRepository;
import com.asmolabs.vectispire.core.issues.persistence.TriageRuleEntity;
import com.asmolabs.vectispire.core.issues.persistence.TriageRuleRepository;
import com.asmolabs.vectispire.core.outbox.OutboxService;
import com.asmolabs.vectispire.core.targets.ContainerView;
import com.asmolabs.vectispire.core.targets.RepositoryView;
import com.asmolabs.vectispire.core.targets.TargetCatalog;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Applies the standing triage rules to the issues a scan or an import has just created (decision 0050 §1).
 *
 * <p><b>Created issues only, and never over a decision.</b> The sync hands this the issues it created, after
 * the save gave them their ids, in the scan's transaction; each is written only while its triage is the
 * {@code under_review} the sync just gave it. An issue that already existed — reopened, refreshed — has a
 * history somebody may have read, and a resolved issue that comes back is the signal a person has to see.
 *
 * <p><b>The triage, never the set of findings.</b> Nothing here filters, hides or resolves an issue: a ruled
 * issue is open, counted as seen, refreshed by the next scan, and resolved when the scanner stops seeing it —
 * exactly like an issue settled by hand. Decision 0007 holds because the rules never touch what was found.
 *
 * <p><b>What each application leaves</b>: on the issue, the rule's status, justification, comment and review
 * date, {@code triaged_by} null and {@code triaged_at} the moment; in its history, one entry of origin {@code rule}
 * naming the rule and the scan, with no actor; for the SOC, one {@code TRIAGE_SETTLED} per scan and rule with the
 * count, raised in this transaction; and in the audit log one entry per scan and rule, queued through the outbox.
 */
@Component
public class StandingRuleApplication {

    private static final Logger log = LoggerFactory.getLogger(StandingRuleApplication.class);

    private static final String RULE = TriageOrigin.RULE.wireName();

    private final TriageRuleRepository rules;
    private final IssueRepository issues;
    private final TriageEventRepository history;
    private final TargetCatalog targets;
    private final OutboxService outbox;
    private final ApplicationEventPublisher events;

    public StandingRuleApplication(
            TriageRuleRepository rules,
            IssueRepository issues,
            TriageEventRepository history,
            TargetCatalog targets,
            OutboxService outbox,
            ApplicationEventPublisher events) {
        this.rules = rules;
        this.issues = issues;
        this.history = history;
        this.targets = targets;
        this.outbox = outbox;
        this.events = events;
    }

    /**
     * A created issue and the finding it was created from, read on the scanner's whole values — the ones the
     * fingerprint is computed from, before anything clips them for a column.
     */
    public record Created(IssueEntity issue, TriageRuleTerms.Candidate finding) {}

    /**
     * Settles each created issue the oldest matching active rule covers.
     *
     * @param scanId the scan that created the issues; null for an import
     * @param importSource the declared SARIF source for an import; null for a scan
     * @return the issues settled, each now carrying its rule's id
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public List<IssueEntity> apply(Long scanId, String importSource, ScanTarget target, List<Created> created, Instant moment) {
        if (created.isEmpty()) {
            return List.of();
        }
        List<Standing> standing = activeFor(target, moment);
        if (standing.isEmpty()) {
            return List.of();
        }

        List<IssueEntity> settled = new ArrayList<>();
        List<TriageEventEntity> entries = new ArrayList<>();
        Map<TriageRuleEntity, Integer> counts = new LinkedHashMap<>();
        for (Created one : created) {
            IssueEntity issue = one.issue();
            if (!TriageStatus.UNDER_REVIEW.wireName().equals(issue.getTriageStatus())) {
                continue;
            }
            // Oldest first: when several match, the oldest applies and the history names it. No merging.
            Optional<Standing> rule = standing.stream().filter(candidate -> candidate.match().matches(one.finding())).findFirst();
            if (rule.isEmpty()) {
                continue;
            }
            TriageRuleEntity decided = rule.get().rule();
            issue.setTriageStatus(decided.getStatus());
            issue.setTriageJustification(decided.getJustification());
            issue.setTriageComment(decided.getComment());
            // Nobody looked at this issue: naming the rule's author or approver here would attribute a decision
            // to a person who never saw it — the reason an expiry and a reopening carry no actor either.
            issue.setTriagedBy(null);
            issue.setTriagedAt(moment);
            issue.setTriageExpiresAt(decided.getExpiresAt());
            issue.setTriageRequestedStatus(null);
            issue.setTriageRuleId(decided.getId());
            settled.add(issue);
            entries.add(entry(issue, decided, scanId, moment));
            counts.merge(decided, 1, Integer::sum);
        }
        if (settled.isEmpty()) {
            return List.of();
        }
        issues.saveAll(settled);
        history.saveAll(entries);

        String where = describe(target);
        String by = scanId != null ? "scan " + scanId : "an import from " + importSource;
        counts.forEach((rule, count) -> {
            String decision = rule.getStatus() + (rule.getJustification() == null ? "" : " (" + rule.getJustification() + ")");
            String sentence = "Standing triage rule " + rule.getId() + " settled " + count + " new issue"
                    + (count == 1 ? "" : "s") + " as " + decision + " on " + where + ", created by " + by + " at "
                    + moment + "; each issue's history records it.";
            events.publishEvent(new SecurityEventRaised(CefEvent.builder(SecurityEventType.TRIAGE_SETTLED, moment)
                    .message(sentence)
                    .target(where)
                    .identifier(rule.getIdentifier())
                    .action(TriageOrigin.RULE.wireName())
                    .externalId("triage-rule-" + rule.getId())
                    .build()));
            outbox.enqueue(new TriageRuleAuditDelivery.Queued(rule.getId(), sentence), TriageRuleAuditDelivery.TYPE);
        });
        return List.copyOf(settled);
    }

    /** A rule that may apply now, with its match read once for the whole scan. */
    private record Standing(TriageRuleEntity rule, TriageRuleTerms.Match match) {}

    /**
     * The target's active rules — its own and its project's, read now so that a repository filed into the project
     * later is covered and one moved out is not — still before their review date, oldest first.
     */
    private List<Standing> activeFor(ScanTarget target, Instant moment) {
        String active = TriageRuleState.ACTIVE.wireName();
        List<TriageRuleEntity> found = new ArrayList<>();
        Optional<Long> project = switch (target) {
            case ScanTarget.Repository repository -> {
                found.addAll(rules.findByStateAndRepositoryIdOrderByIdAsc(active, repository.id()));
                yield targets.repository(repository.id()).map(RepositoryView::projectId);
            }
            case ScanTarget.Container container -> targets.container(container.id()).map(ContainerView::projectId);
        };
        project.ifPresent(projectId -> found.addAll(rules.findByStateAndProjectIdOrderByIdAsc(active, projectId)));

        List<Standing> standing = new ArrayList<>();
        found.stream()
                .sorted(Comparator.comparing(TriageRuleEntity::getId))
                // The hourly turn marks a rule lapsed; until it has, its date already says it decides nothing.
                .filter(rule -> rule.getExpiresAt() != null && rule.getExpiresAt().isAfter(moment))
                .forEach(rule -> matchOf(rule).ifPresent(match -> standing.add(new Standing(rule, match))));
        return standing;
    }

    /**
     * The rule's match as stored. A row that no longer reads — a type this version does not know, a glob written
     * around the validation — applies to nothing: the issue stays under review, which is the side a doubt falls on.
     */
    private static Optional<TriageRuleTerms.Match> matchOf(TriageRuleEntity rule) {
        Optional<FindingType> type = FindingType.fromWireName(rule.getFindingType());
        if (type.isEmpty()) {
            log.warn("Standing triage rule {} names an unknown finding type \"{}\"; it applies to nothing.",
                    rule.getId(), rule.getFindingType());
            return Optional.empty();
        }
        try {
            return Optional.of(new TriageRuleTerms.Match(type.get(), rule.getIdentifier(), PathGlob.parse(rule.getPathGlob()),
                    rule.getTool()));
        } catch (RuntimeException unreadable) {
            log.warn("Standing triage rule {} carries a path glob that does not read ({}); it applies to nothing.",
                    rule.getId(), unreadable.getMessage());
            return Optional.empty();
        }
    }

    private static TriageEventEntity entry(IssueEntity issue, TriageRuleEntity rule, Long scanId, Instant moment) {
        TriageEventEntity entry = new TriageEventEntity();
        entry.setIssueId(issue.getId());
        entry.setFromStatus(TriageStatus.UNDER_REVIEW.wireName());
        entry.setToStatus(rule.getStatus());
        entry.setJustification(rule.getJustification());
        entry.setComment(rule.getComment());
        entry.setActor(null);
        entry.setOrigin(RULE);
        entry.setOccurredAt(moment);
        entry.setExpiresAt(rule.getExpiresAt());
        entry.setScanId(scanId);
        entry.setRuleId(rule.getId());
        return entry;
    }

    private static String describe(ScanTarget target) {
        return switch (target) {
            case ScanTarget.Repository repository -> "repository " + repository.id();
            case ScanTarget.Container container -> "container " + container.id();
        };
    }
}
