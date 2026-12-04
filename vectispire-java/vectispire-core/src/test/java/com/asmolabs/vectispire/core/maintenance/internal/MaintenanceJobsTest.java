package com.asmolabs.vectispire.core.maintenance.internal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.asmolabs.vectispire.common.domain.notifications.OutboxRetry;
import com.asmolabs.vectispire.common.domain.settings.Setting;
import com.asmolabs.vectispire.core.access.SessionCleanupService;
import com.asmolabs.vectispire.core.access.internal.SessionCleanupTask;
import com.asmolabs.vectispire.core.agents.AgentMetrics;
import com.asmolabs.vectispire.core.agents.CredentialedBacklog;
import com.asmolabs.vectispire.core.agents.internal.AgentMetricsTask;
import com.asmolabs.vectispire.core.agents.internal.CredentialedBacklogTask;
import com.asmolabs.vectispire.core.compliance.ComplianceHistoryService;
import com.asmolabs.vectispire.core.compliance.OwaspWeeklyCoverageService;
import com.asmolabs.vectispire.core.compliance.internal.AbandonedReviewsTask;
import com.asmolabs.vectispire.core.compliance.internal.ComplianceHistoryTask;
import com.asmolabs.vectispire.core.compliance.internal.OwaspReviewService;
import com.asmolabs.vectispire.core.compliance.internal.OwaspWeeklyCoverageTask;
import com.asmolabs.vectispire.core.compliance.internal.OwaspWeeklyRetentionTask;
import com.asmolabs.vectispire.core.compliance.internal.SnapshotRetentionTask;
import com.asmolabs.vectispire.core.compliance.persistence.ComplianceSnapshotRepository;
import com.asmolabs.vectispire.core.gate.internal.VerdictRetentionTask;
import com.asmolabs.vectispire.core.gate.persistence.GateVerdictRepository;
import com.asmolabs.vectispire.core.inventory.InventoryBackfill;
import com.asmolabs.vectispire.core.inventory.internal.InventoryBackfillTask;
import com.asmolabs.vectispire.core.issues.IssueTriageService;
import com.asmolabs.vectispire.core.issues.TriageRuleService;
import com.asmolabs.vectispire.core.issues.SlaBreachSignals;
import com.asmolabs.vectispire.core.issues.internal.SlaBreachTask;
import com.asmolabs.vectispire.core.issues.internal.TriageExpiryTask;
import com.asmolabs.vectispire.core.issues.internal.TriageRuleExpiryTask;
import com.asmolabs.vectispire.core.maintenance.MaintenanceTask;
import com.asmolabs.vectispire.core.outbox.OutboxService;
import com.asmolabs.vectispire.core.outbox.internal.NotificationRelayTask;
import com.asmolabs.vectispire.core.outbox.internal.SentMessagesTask;
import com.asmolabs.vectispire.core.checklists.ChecklistReminderService;
import com.asmolabs.vectispire.core.checklists.internal.ChecklistReminderTask;
import com.asmolabs.vectispire.core.posture.PostureDigestService;
import com.asmolabs.vectispire.core.posture.internal.WeeklyDigestTask;
import com.asmolabs.vectispire.core.reportplugins.internal.ReportQueue;
import com.asmolabs.vectispire.core.reportplugins.internal.ReportRunSweepTask;
import com.asmolabs.vectispire.core.reportplugins.internal.ReportEvidenceRetentionTask;
import com.asmolabs.vectispire.core.inventory.BuildSbomInventory;
import com.asmolabs.vectispire.core.inventory.internal.BuildSbomRetentionTask;
import com.asmolabs.vectispire.core.reportplugins.persistence.ReportDocumentRepository;
import com.asmolabs.vectispire.core.reportplugins.persistence.ReportExportRepository;
import com.asmolabs.vectispire.core.scanning.RetentionService;
import com.asmolabs.vectispire.core.scanning.SchedulerService;
import com.asmolabs.vectispire.core.scanning.internal.PlatformMetrics;
import com.asmolabs.vectispire.core.scanning.internal.ScanMetricsTask;
import com.asmolabs.vectispire.core.scanning.internal.ScanRetentionTask;
import com.asmolabs.vectispire.core.scanning.internal.SchedulingTickTask;
import com.asmolabs.vectispire.core.settings.SettingsService;
import com.asmolabs.vectispire.core.targets.RepositoryIdentityService;
import com.asmolabs.vectispire.core.targets.TargetDeletionService;
import com.asmolabs.vectispire.core.targets.internal.RepositoryIdentityTask;
import com.asmolabs.vectispire.core.targets.internal.OrphanedTargetRowsTask;
import com.asmolabs.vectispire.core.threatintel.ThreatIntelFeedService;
import com.asmolabs.vectispire.core.forges.ForgeReviewService;
import com.asmolabs.vectispire.core.forges.ForgeTokenWatch;
import com.asmolabs.vectispire.core.forges.internal.ChangeReviewTask;
import com.asmolabs.vectispire.core.forges.internal.ForgeTokenWatchTask;
import com.asmolabs.vectispire.core.threatintel.internal.EpssScoresSyncTask;
import com.asmolabs.vectispire.core.threatintel.internal.KevCatalogueSyncTask;
import com.asmolabs.vectispire.core.tickets.TicketService;
import com.asmolabs.vectispire.core.tickets.TicketSweepService;
import com.asmolabs.vectispire.core.tickets.internal.TicketSweepTask;
import com.asmolabs.vectispire.core.tickets.internal.TicketTokenCheckTask;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;

/**
 * What the periodic tick actually runs.
 *
 * <p><b>A suite about composition, which is unusual here and earned.</b> Every service below has
 * its own tests and they all passed while one of them was called by nobody:
 * {@code IssueTriageService.expireStale} was reachable only from its own suite, so an acceptance
 * recorded "for thirty days" kept its review date, exported it into SARIF, and never came back.
 * Its javadoc said it was called from this tick — and that sentence was the only place the claim
 * existed.
 *
 * <p>That is the defect this file exists to make impossible, and it is the same shape as the
 * built-in worker that claimed nothing because no bean supplied its runner: <b>a wiring that is
 * not exercised is not wired</b>, and no test of a service can see that its caller is missing.
 * Mocks are the right tool for once — what is being asserted is not what the jobs do, it is that
 * the tick calls them.
 *
 * <p><b>Two halves since the tick stopped naming the services</b> (decision 0029). Each module
 * contributes a {@link MaintenanceTask}; this suite runs the tick over {@link #COMPOSITION} — the
 * tasks, built on mocks — and asserts every call, while {@code MaintenanceCompositionTest} asserts
 * that the running application contributes exactly those tasks, in that order. Either half alone
 * would prove less than its name: the first a list written by hand, the second beans that might call
 * nothing.
 */
@DisplayName("the periodic tick")
class MaintenanceJobsTest {

    /** Every task the application contributes, in the order it runs them. */
    static final List<Class<? extends MaintenanceTask>> COMPOSITION = List.of(
            NotificationRelayTask.class,
            SchedulingTickTask.class,
            CredentialedBacklogTask.class,
            ReportRunSweepTask.class,
            ScanMetricsTask.class,
            AgentMetricsTask.class,
            ScanRetentionTask.class,
            SentMessagesTask.class,
            TicketSweepTask.class,
            TicketTokenCheckTask.class,
            ForgeTokenWatchTask.class,
            InventoryBackfillTask.class,
            RepositoryIdentityTask.class,
            TriageRuleExpiryTask.class,
            TriageExpiryTask.class,
            SlaBreachTask.class,
            WeeklyDigestTask.class,
            ChecklistReminderTask.class,
            ComplianceHistoryTask.class,
            OwaspWeeklyCoverageTask.class,
            SessionCleanupTask.class,
            VerdictRetentionTask.class,
            SnapshotRetentionTask.class,
            OwaspWeeklyRetentionTask.class,
            ReportEvidenceRetentionTask.class,
            BuildSbomRetentionTask.class,
            AbandonedReviewsTask.class,
            KevCatalogueSyncTask.class,
            EpssScoresSyncTask.class,
            ChangeReviewTask.class,
            OrphanedTargetRowsTask.class);

    private RetentionService retention;
    private OutboxService outbox;
    private TicketSweepService tickets;
    private TicketService trackerToken;
    private SessionCleanupService sessions;
    private InventoryBackfill backfill;
    private RepositoryIdentityService identities;
    private SchedulerService scheduler;
    private CredentialedBacklog backlog;
    private IssueTriageService triage;
    private TriageRuleService triageRules;
    private SlaBreachSignals breaches;
    private PostureDigestService digest;
    private ChecklistReminderService reminders;
    private TargetDeletionService targetDeletion;
    private ComplianceHistoryService complianceHistory;
    private OwaspWeeklyCoverageService owaspWeekly;
    private GateVerdictRepository verdicts;
    private ComplianceSnapshotRepository snapshots;
    private OwaspReviewService reviews;
    private ThreatIntelFeedService feed;
    private ReportExportRepository reportExports;
    private ReportQueue reportQueue;
    private ReportDocumentRepository reportDocuments;
    private ForgeReviewService forgeReviews;
    private ForgeTokenWatch forgeTokens;
    private BuildSbomInventory buildSboms;
    private PlatformMetrics scanMetrics;
    private AgentMetrics agentMetrics;
    private List<MaintenanceTask> tasks;
    private MaintenanceJobs jobs;

    @BeforeEach
    void wire() {
        retention = mock(RetentionService.class);
        outbox = mock(OutboxService.class);
        tickets = mock(TicketSweepService.class);
        trackerToken = mock(TicketService.class);
        sessions = mock(SessionCleanupService.class);
        backfill = mock(InventoryBackfill.class);
        identities = mock(RepositoryIdentityService.class);
        scheduler = mock(SchedulerService.class);
        backlog = mock(CredentialedBacklog.class);
        triage = mock(IssueTriageService.class);
        triageRules = mock(TriageRuleService.class);
        breaches = mock(SlaBreachSignals.class);
        digest = mock(PostureDigestService.class);
        reminders = mock(ChecklistReminderService.class);
        targetDeletion = mock(TargetDeletionService.class);
        complianceHistory = mock(ComplianceHistoryService.class);
        owaspWeekly = mock(OwaspWeeklyCoverageService.class);
        verdicts = mock(GateVerdictRepository.class);
        snapshots = mock(ComplianceSnapshotRepository.class);
        reviews = mock(OwaspReviewService.class);
        feed = mock(ThreatIntelFeedService.class);
        reportExports = mock(ReportExportRepository.class);
        reportQueue = mock(ReportQueue.class);
        reportDocuments = mock(ReportDocumentRepository.class);
        forgeReviews = mock(ForgeReviewService.class);
        forgeTokens = mock(ForgeTokenWatch.class);
        buildSboms = mock(BuildSbomInventory.class);
        scanMetrics = mock(PlatformMetrics.class);
        agentMetrics = mock(AgentMetrics.class);
        SettingsService settings = mock(SettingsService.class);
        Clock clock = Clock.fixed(Instant.parse("2026-09-26T03:00:00Z"), ZoneOffset.UTC);

        when(sessions.prune()).thenReturn(new SessionCleanupService.CleanupResult(0, 0, 0, 0, 0));
        when(settings.asInt(Setting.EVIDENCE_RETENTION_DAYS)).thenReturn(400);
        when(triage.expireStale()).thenReturn(List.of());
        when(triageRules.lapseDue()).thenReturn(List.of());
        when(feed.syncIfDue()).thenReturn(java.util.Optional.empty());
        when(feed.syncEpssIfDue()).thenReturn(java.util.Optional.empty());
        when(backlog.unserved()).thenReturn(CredentialedBacklog.Unserved.NONE);

        tasks = List.of(
                new NotificationRelayTask(outbox),
                new SchedulingTickTask(scheduler),
                new CredentialedBacklogTask(backlog, clock),
                new ReportRunSweepTask(reportQueue),
                new ScanMetricsTask(scanMetrics),
                new AgentMetricsTask(agentMetrics),
                new ScanRetentionTask(retention),
                new SentMessagesTask(outbox),
                new TicketSweepTask(tickets),
                new TicketTokenCheckTask(trackerToken),
                new ForgeTokenWatchTask(forgeTokens),
                new InventoryBackfillTask(backfill),
                new RepositoryIdentityTask(identities),
                new TriageRuleExpiryTask(triageRules),
                new TriageExpiryTask(triage),
                new SlaBreachTask(breaches),
                new WeeklyDigestTask(digest),
                new ChecklistReminderTask(reminders),
                new ComplianceHistoryTask(complianceHistory),
                new OwaspWeeklyCoverageTask(owaspWeekly),
                new SessionCleanupTask(sessions),
                new VerdictRetentionTask(verdicts, settings, clock),
                new SnapshotRetentionTask(snapshots, settings, clock),
                new OwaspWeeklyRetentionTask(owaspWeekly, settings, clock),
                new ReportEvidenceRetentionTask(reportExports, reportDocuments, settings, clock),
                new BuildSbomRetentionTask(buildSboms, settings, clock),
                new AbandonedReviewsTask(reviews),
                new KevCatalogueSyncTask(feed),
                new EpssScoresSyncTask(feed),
                new ChangeReviewTask(forgeReviews),
                new OrphanedTargetRowsTask(targetDeletion));
        jobs = new MaintenanceJobs(tasks);
    }

    @Test
    @DisplayName("the tasks built here are the composition the application is held to")
    void theseAreTheComposition() {
        // Without this, a task added to COMPOSITION and not built above would leave every assertion
        // below green while the new task was never run.
        assertThat(tasks).map(Object::getClass).containsExactlyElementsOf(COMPOSITION);
    }

    @Test
    @DisplayName("the hourly turn expires the triage decisions that reached their review date")
    void expiredTriagesAreBroughtBack() {
        jobs.hourlyMaintenance();

        // The assertion the codebase was missing. Without this call an accepted risk is permanent
        // — and permanent silently, because the date is stored, displayed in exports, and simply
        // never acted upon.
        verify(triage).expireStale();
    }

    @Test
    @DisplayName("and everything else the turn is responsible for, in its order")
    void theWholeTurnRuns() {
        jobs.hourlyMaintenance();

        // Listed rather than counted: a job added to the tick and forgotten here would leave this
        // suite green while proving one thing fewer, which is how a composition test comes to
        // cover less than its name says. In order, because two positions matter: the decisions
        // expire before the digest and the compliance capture read the backlog, and the orphaned
        // rows go last.
        InOrder turn = inOrder(retention, outbox, tickets, trackerToken, forgeTokens, backfill, identities, triageRules, triage,
                breaches, digest,
                reminders, complianceHistory, owaspWeekly, sessions, verdicts, snapshots, reportExports, reportDocuments, buildSboms, reviews, feed,
                forgeReviews,
                targetDeletion);
        turn.verify(retention).prune();
        turn.verify(outbox).pruneSent();
        turn.verify(tickets).sweep();
        // The only caller of the tracker token's check: without it an expiry is read when the token is saved
        // and never again, and nothing says it is near until the sweep starts failing.
        turn.verify(trackerToken).checkTokenIfDue();
        // The only caller of the forge connections' token watch: without it a connection's token lapses with a word
        // on its list as the only trace, and no channel, audit entry or SIEM event says so.
        turn.verify(forgeTokens).watch();
        turn.verify(backfill).runOnce();
        // The only writer of the guard on the rows V73 found: without it, a second filing of any target
        // registered before the upgrade is accepted for as long as the install lives.
        turn.verify(identities).keyUnkeyed();
        // The only caller of a standing rule's lapse (decision 0050 §6): without it a rule past its date applies to
        // nothing and still reads active on every screen, in the register and in the audit trail. Before the expiry,
        // which brings the issues it settled back under review in the same turn.
        turn.verify(triageRules).lapseDue();
        turn.verify(triage).expireStale();
        // After the expiry, so an acceptance that lapsed this turn counts; nothing else ever asks
        // which deadlines have passed, so without this call no SLA breach reaches the SOC.
        turn.verify(breaches).signalCrossings();
        turn.verify(digest).runOnce();
        // The only caller of the checklist reminder: without it the contacts a project links are a list nobody is
        // ever written to.
        turn.verify(reminders).runOnce();
        turn.verify(complianceHistory).capture();
        // The only caller of the weekly OWASP record: a week it does not run in is a week whose state
        // nobody can recover afterwards. After the expiry, like the compliance capture.
        turn.verify(owaspWeekly).capture();
        turn.verify(sessions).prune();
        turn.verify(verdicts).deleteBefore(any());
        turn.verify(snapshots).deleteBefore(any());
        // The only purge of the weekly record by age: without it the table grows by ten rows per target
        // and week for as long as the install lives.
        turn.verify(owaspWeekly).purgeEndedBefore(any());
        // The only purge of the exports report runs were given — a project's whole state, up to 64 MiB a run.
        turn.verify(reportExports).deleteCreatedBefore(any());
        // And of their signed documents, up to 50 MiB a run, which nothing else ever removes but a project's deletion.
        turn.verify(reportDocuments).deleteCreatedBefore(any());
        // The only purge of the build SBOMs pipelines send, one per build, which nothing else removes but a
        // repository's deletion.
        turn.verify(buildSboms).purgeImportedBefore(any());
        turn.verify(reviews).settleAbandoned();
        // The only thing that keeps the KEV catalogue from being as old as the last button press.
        turn.verify(feed).syncIfDue();
        // And the EPSS scores from being as old as that, or as the per-scan question they replace.
        turn.verify(feed).syncEpssIfDue();
        // The only caller of the forges' change-review readings: without it every change_review line says "no
        // reading yet" for as long as the install lives, and one reading goes stale after the rule's age.
        turn.verify(forgeReviews).readDue();
        turn.verify(targetDeletion).purgeOrphanedTargetData();
    }

    @Test
    @DisplayName("the hourly turn neither relays nor schedules")
    void theHourlyTurnIsOnlyTheHourlyTasks() {
        jobs.hourlyMaintenance();

        verify(outbox, never()).relay(anyInt());
        verify(scheduler, never()).runOnce();
        verify(backlog, never()).unserved();
        verify(reportQueue, never()).failUnclaimed();
        verify(scanMetrics, never()).refresh();
        verify(agentMetrics, never()).refresh();
    }

    @Test
    @DisplayName("a job that throws ends its own run only: the jobs after it run, and so does the next turn")
    void aFailureIsContainedButTheTurnGoesOn() {
        when(retention.prune()).thenThrow(new IllegalStateException("disk full"));
        when(triage.expireStale()).thenThrow(new IllegalStateException("lock timeout"));

        // Swallowed by design — housekeeping must not bring down the process serving requests.
        // The first job failing used to end the turn, so a purge failing every hour kept every
        // job after it from running at all: acceptances never lapsed, the digest never left. Two
        // failures, the first and one in the middle, and every other job still runs, in order.
        jobs.hourlyMaintenance();

        InOrder turn = inOrder(retention, outbox, tickets, backfill, identities, triage, digest, complianceHistory, sessions,
                verdicts, snapshots, targetDeletion);
        turn.verify(retention).prune();
        turn.verify(outbox).pruneSent();
        turn.verify(tickets).sweep();
        turn.verify(backfill).runOnce();
        // The only writer of the guard on the rows V73 found: without it, a second filing of any target
        // registered before the upgrade is accepted for as long as the install lives.
        turn.verify(identities).keyUnkeyed();
        turn.verify(triage).expireStale();
        turn.verify(digest).runOnce();
        turn.verify(complianceHistory).capture();
        turn.verify(sessions).prune();
        turn.verify(verdicts).deleteBefore(any());
        turn.verify(snapshots).deleteBefore(any());
        turn.verify(targetDeletion).purgeOrphanedTargetData();

        // And the guard resets, so one failing job does not silence the tick for ever.
        jobs.hourlyMaintenance();
        verify(retention, times(2)).prune();
        verify(targetDeletion, times(2)).purgeOrphanedTargetData();
    }

    @Test
    @DisplayName("the relay and the scheduler are their own turns, at their own intervals")
    void theOtherTwoJobs() {
        jobs.relayNotifications();
        jobs.scheduleDueScans();

        // Separate methods because they run at separate intervals: the relay every minute, the
        // scheduler every minute, the housekeeping hourly. A single method would have to run at
        // the shortest of the three.
        verify(outbox).relay(anyInt());
        verify(scheduler).runOnce();
        // On the scheduler's minute: the scans needing a credential that nobody able to be handed it
        // can take, which only a log line and a gauge would otherwise ever say.
        verify(backlog).unserved();
        // On that minute too, and on every instance: the only sweep of the report runs where no executor is — a
        // control plane restarted with its built-in worker off kept them pending and running for ever.
        verify(reportQueue).failLapsed();
        verify(reportQueue).failUnclaimed();
        // The only readers of the gauges' figures: a scrape reads what these last found and never
        // queries, so without them every database gauge would read NaN for as long as the process ran.
        verify(scanMetrics).refresh();
        verify(agentMetrics).refresh();
        verify(retention, never()).prune();
    }

    @Test
    @DisplayName("the relay asks for the batch size the backoff policy names")
    void theRelayBatchIsThePolicys() {
        jobs.relayNotifications();

        // Not a number chosen here: the policy owns it, and two answers to "how many per pass"
        // would drift.
        verify(outbox).relay(OutboxRetry.MAX_PER_PASS);
    }

    @Test
    @DisplayName("the hourly turn offers to send the weekly report")
    void theWeeklyReportIsOffered() {
        jobs.hourlyMaintenance();

        // A weekly report has no queue — it is derived from the database, so a failed send is
        // recomputed next turn — which makes this call the only thing that makes the feature
        // exist. Exactly the shape `expireStale` had while its javadoc claimed this tick ran it.
        verify(digest).runOnce();
    }
}
