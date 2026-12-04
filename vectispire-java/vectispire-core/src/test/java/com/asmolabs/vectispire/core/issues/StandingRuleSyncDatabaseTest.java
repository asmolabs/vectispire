package com.asmolabs.vectispire.core.issues;

import static org.assertj.core.api.Assertions.assertThat;

import com.asmolabs.vectispire.common.domain.issues.FindingType;
import com.asmolabs.vectispire.common.domain.issues.IssueState;
import com.asmolabs.vectispire.common.domain.issues.Severity;
import com.asmolabs.vectispire.common.domain.issues.TriageOrigin;
import com.asmolabs.vectispire.common.domain.issues.TriageRuleState;
import com.asmolabs.vectispire.common.domain.issues.TriageStatus;
import com.asmolabs.vectispire.common.domain.scans.ScanStatus;
import com.asmolabs.vectispire.common.domain.siem.CefEvent;
import com.asmolabs.vectispire.common.domain.siem.SecurityEventRaised;
import com.asmolabs.vectispire.common.domain.siem.SecurityEventType;
import com.asmolabs.vectispire.core.VectispireContextTest;
import com.asmolabs.vectispire.core.issues.internal.TriageRuleAuditDelivery;
import com.asmolabs.vectispire.core.issues.persistence.IssueEntity;
import com.asmolabs.vectispire.core.issues.persistence.IssueRepository;
import com.asmolabs.vectispire.core.issues.persistence.TriageEventEntity;
import com.asmolabs.vectispire.core.issues.persistence.TriageEventRepository;
import com.asmolabs.vectispire.core.issues.persistence.TriageRuleEntity;
import com.asmolabs.vectispire.core.issues.persistence.TriageRuleRepository;
import com.asmolabs.vectispire.core.outbox.persistence.OutboxMessageEntity;
import com.asmolabs.vectispire.core.outbox.persistence.OutboxMessageRepository;
import com.asmolabs.vectispire.core.scanning.ObservedFindings;
import com.asmolabs.vectispire.core.scanning.persistence.FindingEntity;
import com.asmolabs.vectispire.core.scanning.persistence.ScanEntity;
import com.asmolabs.vectispire.core.scanning.persistence.ScanRepository;
import com.asmolabs.vectispire.core.targets.persistence.GitRepositoryRepository;
import com.asmolabs.vectispire.core.targets.persistence.ProjectEntity;
import com.asmolabs.vectispire.core.targets.persistence.ProjectRepository;
import com.asmolabs.vectispire.core.targets.persistence.RepositoryEntity;
import com.asmolabs.vectispire.core.targets.persistence.SolutionEntity;
import com.asmolabs.vectispire.core.targets.persistence.SolutionRepository;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.event.ApplicationEvents;
import org.springframework.test.context.event.RecordApplicationEvents;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * A standing triage rule applied by the sync, against a database (decision 0050 §1).
 *
 * <p>The three properties the decision rests on, each executed: a rule decides the issues a scan creates and
 * nothing that already existed; its decision is one entry of each issue's history, of origin {@code rule}, naming
 * the rule and no person; and it never touches what was found — a ruled issue is open, and resolved when the
 * scanner stops seeing it, like any other.
 */
@DisplayName("a standing triage rule, applied by the sync")
@RecordApplicationEvents
class StandingRuleSyncDatabaseTest extends VectispireContextTest {

    private static final String FIXTURES = "src/test/fixtures/key.json";

    @Autowired
    private IssueSyncService sync;

    @Autowired
    private IssueRepository issues;

    @Autowired
    private ScanRepository scans;

    @Autowired
    private TriageEventRepository history;

    @Autowired
    private TriageRuleRepository rules;

    @Autowired
    private GitRepositoryRepository repositories;

    @Autowired
    private SolutionRepository solutions;

    @Autowired
    private ProjectRepository projects;

    @Autowired
    private OutboxMessageRepository outbox;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private TransactionTemplate transactions;

    @Autowired
    private ApplicationEvents published;

    private long repositoryId;

    @BeforeEach
    void seed() {
        repositoryId = repository();
    }

    @Test
    @DisplayName("settles the issue a scan creates, with one history entry naming the rule and nobody")
    void settlesACreatedIssue() {
        TriageRuleEntity rule = rule(r -> r.setRepositoryId(repositoryId));
        ScanEntity scan = scan(repositoryId);

        reconcile(scan, List.of(secret(scan, "generic-api-key", FIXTURES)));

        IssueEntity issue = issues.findAll().getFirst();
        assertThat(issue.getTriageStatus()).isEqualTo(TriageStatus.NOT_AFFECTED.wireName());
        assertThat(issue.getTriageJustification()).isEqualTo("component_not_present");
        assertThat(issue.getTriageComment()).isEqualTo(rule.getComment());
        assertThat(issue.getTriageExpiresAt()).isEqualTo(rule.getExpiresAt());
        assertThat(issue.getTriagedBy()).as("nobody looked at this issue").isNull();
        assertThat(issue.getTriageRuleId()).isEqualTo(rule.getId());

        List<TriageEventEntity> entries = history.findByIssueIdOrderByOccurredAtAscIdAsc(issue.getId());
        assertThat(entries).singleElement().satisfies(entry -> {
            assertThat(entry.getOrigin()).isEqualTo(TriageOrigin.RULE.wireName());
            assertThat(entry.getRuleId()).isEqualTo(rule.getId());
            assertThat(entry.getActor()).isNull();
            assertThat(entry.getScanId()).isEqualTo(scan.getId());
            assertThat(entry.getFromStatus()).isEqualTo(TriageStatus.UNDER_REVIEW.wireName());
            assertThat(entry.getToStatus()).isEqualTo(TriageStatus.NOT_AFFECTED.wireName());
        });

        // The audit entry leaves after the commit, through the outbox: one per scan and rule.
        assertThat(outbox.findAll()).map(OutboxMessageEntity::getMessageType).containsOnlyOnce(TriageRuleAuditDelivery.TYPE);
        // And the SOC hears of it in the scan's own transaction: the leak names the rule that settled it, and one
        // TRIAGE_SETTLED counts what the rule decided.
        List<CefEvent> events = published.stream(SecurityEventRaised.class).map(SecurityEventRaised::event).toList();
        assertThat(events).anySatisfy(event -> {
            assertThat(event.eventType()).isEqualTo(SecurityEventType.SECRET_LEAK_DETECTED);
            assertThat(event.message()).contains("settled by standing rule " + rule.getId());
        });
        assertThat(events).anySatisfy(event -> {
            assertThat(event.eventType()).isEqualTo(SecurityEventType.TRIAGE_SETTLED);
            assertThat(event.message()).contains("Standing triage rule " + rule.getId() + " settled 1 new issue");
        });
    }

    @Test
    @DisplayName("never hides a finding: the ruled issue is open, and resolved when the scanner stops seeing it")
    void neverHides() {
        rule(r -> r.setRepositoryId(repositoryId));
        ScanEntity first = scan(repositoryId);
        IssueSyncService.SyncResult created = reconcile(first, List.of(secret(first, "generic-api-key", FIXTURES)));

        assertThat(created.created()).isEqualTo(1);
        assertThat(issues.findAll().getFirst().getState()).isEqualTo(IssueState.OPEN.wireName());

        ScanEntity second = scan(repositoryId);
        IssueSyncService.SyncResult seenAgain = reconcile(second, List.of(secret(second, "generic-api-key", FIXTURES)));
        assertThat(seenAgain.stillOpen()).isEqualTo(1);
        assertThat(issues.findAll().getFirst().getTimesSeen()).isEqualTo(2);

        IssueSyncService.SyncResult gone = reconcile(scan(repositoryId), List.of());
        assertThat(gone.resolved()).isEqualTo(1);
        assertThat(issues.findAll().getFirst().getState()).isEqualTo(IssueState.RESOLVED.wireName());
    }

    @Test
    @DisplayName("decides only what the scan creates: an issue that existed, or one that comes back, stays as it is")
    void onlyCreatedIssues() {
        ScanEntity first = scan(repositoryId);
        reconcile(first, List.of(secret(first, "generic-api-key", FIXTURES),
                secret(first, "generic-api-key", "src/test/fixtures/other.json")));
        IssueEntity returning = issues.findAll().stream()
                .filter(issue -> issue.getFilePath().endsWith("other.json")).findFirst().orElseThrow();
        // Fixed, then gone, then back: the reopening puts it under review, and a person has to see that.
        returning.setTriageStatus(TriageStatus.FIXED.wireName());
        issues.save(returning);
        ScanEntity without = scan(repositoryId);
        reconcile(without, List.of(secret(without, "generic-api-key", FIXTURES)));

        TriageRuleEntity rule = rule(r -> r.setRepositoryId(repositoryId));
        ScanEntity later = scan(repositoryId);
        reconcile(later, List.of(secret(later, "generic-api-key", FIXTURES),
                secret(later, "generic-api-key", "src/test/fixtures/other.json"),
                secret(later, "generic-api-key", "src/test/fixtures/new.json")));

        assertThat(issues.findAll()).allSatisfy(issue -> {
            if (issue.getFilePath().endsWith("new.json")) {
                assertThat(issue.getTriageRuleId()).isEqualTo(rule.getId());
            } else {
                assertThat(issue.getTriageRuleId()).as(issue.getFilePath()).isNull();
                assertThat(issue.getTriageStatus()).as(issue.getFilePath()).isEqualTo(TriageStatus.UNDER_REVIEW.wireName());
            }
        });
        assertThat(jdbc.queryForObject("select count(*) from t_issue_triage_event where origin = 'rule'", Long.class))
                .isEqualTo(1L);
    }

    @Test
    @DisplayName("matches what it names: another rule id, another directory or another repository is not covered")
    void matchesWhatItNames() {
        long other = repository();
        rule(r -> r.setRepositoryId(repositoryId));
        ScanEntity scan = scan(repositoryId);
        reconcile(scan, List.of(secret(scan, "aws-access-token", FIXTURES), secret(scan, "generic-api-key", "src/main/key.json")));
        ScanEntity theirs = scan(other);
        reconcile(theirs, List.of(secret(theirs, "generic-api-key", FIXTURES)));

        assertThat(issues.findAll()).allSatisfy(issue -> {
            assertThat(issue.getTriageRuleId()).isNull();
            assertThat(issue.getTriageStatus()).isEqualTo(TriageStatus.UNDER_REVIEW.wireName());
        });
    }

    @Test
    @DisplayName("the oldest of two matching rules decides, and the history names it")
    void oldestWins() {
        TriageRuleEntity older = rule(r -> r.setRepositoryId(repositoryId));
        rule(r -> {
            r.setRepositoryId(repositoryId);
            r.setStatus(TriageStatus.WILL_NOT_FIX.wireName());
            r.setJustification(null);
        });
        ScanEntity scan = scan(repositoryId);
        reconcile(scan, List.of(secret(scan, "generic-api-key", FIXTURES)));

        IssueEntity issue = issues.findAll().getFirst();
        assertThat(issue.getTriageRuleId()).isEqualTo(older.getId());
        assertThat(issue.getTriageStatus()).isEqualTo(TriageStatus.NOT_AFFECTED.wireName());
        assertThat(history.findByIssueIdOrderByOccurredAtAscIdAsc(issue.getId())).singleElement()
                .satisfies(entry -> assertThat(entry.getRuleId()).isEqualTo(older.getId()));
    }

    @Test
    @DisplayName("a rule past its review date, or not active, decides nothing")
    void onlyAnActiveRuleBeforeItsDate() {
        rule(r -> {
            r.setRepositoryId(repositoryId);
            r.setExpiresAt(Instant.now().minus(Duration.ofMinutes(1)));
        });
        for (TriageRuleState state : List.of(TriageRuleState.PENDING_APPROVAL, TriageRuleState.RETIRED,
                TriageRuleState.REVOKED, TriageRuleState.LAPSED, TriageRuleState.REFUSED)) {
            rule(r -> {
                r.setRepositoryId(repositoryId);
                r.setState(state.wireName());
            });
        }
        ScanEntity scan = scan(repositoryId);
        reconcile(scan, List.of(secret(scan, "generic-api-key", FIXTURES)));

        IssueEntity issue = issues.findAll().getFirst();
        assertThat(issue.getTriageRuleId()).isNull();
        assertThat(issue.getTriageStatus()).isEqualTo(TriageStatus.UNDER_REVIEW.wireName());
        assertThat(outbox.findAll()).map(OutboxMessageEntity::getMessageType).doesNotContain(TriageRuleAuditDelivery.TYPE);
    }

    @Test
    @DisplayName("a project's rule covers the repositories filed in it when the scan runs")
    void projectScope() {
        long project = project();
        jdbc.update("update t_repository set project_id = ? where id = ?", project, repositoryId);
        TriageRuleEntity rule = rule(r -> r.setProjectId(project));
        ScanEntity scan = scan(repositoryId);

        reconcile(scan, List.of(secret(scan, "generic-api-key", FIXTURES)));

        assertThat(issues.findAll().getFirst().getTriageRuleId()).isEqualTo(rule.getId());
    }

    private IssueSyncService.SyncResult reconcile(ScanEntity scan, List<FindingEntity> findings) {
        return transactions.execute(status -> sync.sync(scan.getId(), scan.target(), ObservedFindings.of(findings),
                Set.of(FindingType.SECRET), Map.of(), result -> {}));
    }

    private TriageRuleEntity rule(java.util.function.Consumer<TriageRuleEntity> shape) {
        TriageRuleEntity rule = new TriageRuleEntity();
        rule.setState(TriageRuleState.ACTIVE.wireName());
        rule.setFindingType(FindingType.SECRET.wireName());
        rule.setIdentifier("generic-api-key");
        rule.setPathGlob("src/test/**");
        rule.setStatus(TriageStatus.NOT_AFFECTED.wireName());
        rule.setJustification("component_not_present");
        rule.setComment("Placeholders the tests write");
        // To the microsecond, which is what MySQL keeps: on Linux the clock reads nanoseconds, and the
        // issue — which takes the date the sync reads back — would differ from this in-memory copy by them.
        rule.setExpiresAt(Instant.now().truncatedTo(ChronoUnit.MICROS).plus(Duration.ofDays(30)));
        rule.setProposedBy("alice");
        rule.setProposedAt(Instant.now());
        rule.setApprovedBy("bob");
        rule.setApprovedAt(Instant.now());
        shape.accept(rule);
        return rules.save(rule);
    }

    private long repository() {
        RepositoryEntity repository = new RepositoryEntity();
        repository.setUrl("https://example.invalid/app-" + System.nanoTime() + ".git");
        repository.setBranch("main");
        return repositories.save(repository).getId();
    }

    private long project() {
        SolutionEntity solution = new SolutionEntity();
        solution.setName("solution-" + System.nanoTime());
        solution.setCreatedAt(Instant.now());
        ProjectEntity project = new ProjectEntity();
        project.setSolutionId(solutions.save(solution).getId());
        project.setName("project-" + System.nanoTime());
        project.setCreatedAt(Instant.now());
        return projects.save(project).getId();
    }

    private ScanEntity scan(long repoId) {
        ScanEntity scan = new ScanEntity();
        scan.setRepoId(repoId);
        scan.setBranch("main");
        scan.setStatus(ScanStatus.SCANNING.wireName());
        scan.setCreatedAt(Instant.now());
        return scans.save(scan);
    }

    private static FindingEntity secret(ScanEntity scan, String rule, String path) {
        FindingEntity finding = new FindingEntity();
        finding.setScanId(scan.getId());
        finding.setType(FindingType.SECRET.wireName());
        finding.setIdentifier(rule);
        finding.setSeverity(Severity.HIGH.wireName());
        finding.setSource("gitleaks");
        finding.setFilePath(path);
        finding.setLine(3);
        finding.setCreatedAt(Instant.now());
        finding.setIsKev(false);
        return finding;
    }
}
