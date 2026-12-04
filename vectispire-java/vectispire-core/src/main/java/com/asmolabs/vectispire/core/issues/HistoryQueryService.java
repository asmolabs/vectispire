package com.asmolabs.vectispire.core.issues;

import com.asmolabs.vectispire.common.domain.paging.Batches;
import com.asmolabs.vectispire.common.domain.access.Visibility;
import com.asmolabs.vectispire.common.domain.issues.IssueState;
import com.asmolabs.vectispire.common.domain.issues.TriageOrigin;
import com.asmolabs.vectispire.common.domain.paging.ListWindow;
import com.asmolabs.vectispire.common.domain.targets.RepositoryUrl;
import com.asmolabs.vectispire.common.domain.targets.ScanTarget;
import com.asmolabs.vectispire.core.access.RowVisibility;
import com.asmolabs.vectispire.core.issues.persistence.IssueEntity;
import com.asmolabs.vectispire.core.issues.persistence.IssueRepository;
import com.asmolabs.vectispire.core.issues.persistence.TriageEventEntity;
import com.asmolabs.vectispire.core.issues.persistence.TriageEventRepository;
import com.asmolabs.vectispire.core.scanning.ScanCatalog;
import com.asmolabs.vectispire.core.scanning.ScanFindingView;
import com.asmolabs.vectispire.core.scanning.ScanView;
import com.asmolabs.vectispire.core.settings.BrandingProperties;
import com.asmolabs.vectispire.core.targets.RepositoryView;
import com.asmolabs.vectispire.core.targets.TargetCatalog;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;

/**
 * The trail that shows a finding was taken into account, joined from the three tables it lives
 * apart in — see {@code HistoryController} for what the trail is for.
 *
 * <p><b>Every entry point takes the caller's visibility</b> and refuses a repository they were not
 * given in the words an absent one gets, so the screen, the CSV and the PDF cannot disagree about
 * who may read them.
 */
@Service
public class HistoryQueryService {

    /**
     * The trail is a report, not a feed: a target with a thousand scans is read by period, and
     * a page that returned all of them would be neither faster nor more useful.
     */
    private static final int MAX_SCANS = 200;

    /** Issues per lookup: far under every engine's bind-parameter ceiling. */
    private static final int ISSUE_BATCH = 1_000;

    private static final int MAX_FINDINGS = 500;

    private final TargetCatalog targets;
    private final ScanCatalog scans;
    private final IssueRepository issues;
    private final TriageEventRepository events;
    private final BrandingProperties branding;
    private final Clock clock;

    public HistoryQueryService(
            TargetCatalog targets,
            ScanCatalog scans,
            IssueRepository issues,
            TriageEventRepository events,
            BrandingProperties branding,
            Clock clock) {
        this.targets = targets;
        this.scans = scans;
        this.issues = issues;
        this.events = events;
        this.branding = branding;
        this.clock = clock;
    }

    /**
     * The repositories the allowance permits, most recently scanned first, all of them or one page.
     *
     * <p><b>Ordered before any row is built, and the page cut after the allowance.</b> A row costs three
     * reads of its own — its last two hundred scans, its open count, its reopenings — so the order is read
     * for the estate in one grouped statement (each repository's newest scan instant, the very figure the
     * row shows as {@code lastScanAt}) and only the page's rows are built. The offset counts what the caller
     * sees: counted over the estate, a restricted reader's second page would start among repositories they
     * may not see.
     *
     * <p>A repository never scanned comes last, and two that share an instant — every never-scanned one —
     * by identifier: the sort was stable over the table's order before, which is the identifier's on MySQL
     * and whatever the heap holds on PostgreSQL, and a page needs an order that is total.
     *
     * @param limit rows per page, or null for every repository ({@link ListWindow#requested})
     * @throws com.asmolabs.vectispire.common.domain.errors.InvalidInputException a window the rule refuses
     */
    public List<TriageHistory.Repository> repositories(Visibility allowed, Integer limit, Integer offset) {
        Optional<ListWindow> window = ListWindow.requested(limit, offset);
        Map<Long, Instant> lastScanAt = scans.lastScanAtPerRepository();
        List<RepositoryView> ordered = targets.repositories().stream()
                .filter(repository -> allowed.permits(new ScanTarget.Repository(repository.id())))
                .sorted(Comparator.comparing(
                                (RepositoryView repository) -> lastScanAt.get(repository.id()),
                                Comparator.nullsLast(Comparator.reverseOrder()))
                        .thenComparing(RepositoryView::id))
                .toList();
        return window.map(page -> page.of(ordered)).orElse(ordered).stream()
                .map(this::rowOf)
                .toList();
    }

    public TriageHistory.Dossier dossier(long id, int limit, Visibility allowed) {
        RepositoryView repository = visible(id, allowed);
        return new TriageHistory.Dossier(rowOf(repository), scanRows(id, limit), clock.instant());
    }

    /** The CSV export, as UTF-8 bytes. */
    public byte[] csv(long id, Visibility allowed) {
        RepositoryView repository = visible(id, allowed);
        return TriageHistoryCsv.render(rowOf(repository), scanRows(id, MAX_SCANS)).getBytes(StandardCharsets.UTF_8);
    }

    public byte[] pdf(long id, Visibility allowed) {
        RepositoryView repository = visible(id, allowed);
        return TriageHistoryReport.render(rowOf(repository), scanRows(id, MAX_SCANS), clock.instant(), branding.name());
    }

    private RepositoryView visible(long id, Visibility allowed) {
        // 404 rather than 403 when it exists but is not visible, in the same words as when it does
        // not exist — see `RowVisibility`.
        return RowVisibility.requireVisibleRepository(targets.repository(id).orElse(null), id, allowed);
    }

    private TriageHistory.Repository rowOf(RepositoryView repository) {
        List<ScanView> history = scans.history(repository.id(), null, MAX_SCANS);

        // The most recent scan that actually read a version, not the most recent scan: a failed
        // clone would otherwise blank the version the day it happens, and a target would appear
        // to have lost the identity it still has.
        String version = history.stream()
                .map(ScanView::version)
                .filter(value -> value != null && !value.isBlank())
                .findFirst()
                .orElse(null);
        String type = history.stream()
                .map(ScanView::projectType)
                .filter(value -> value != null && !value.isBlank())
                .findFirst()
                .orElse(null);

        return new TriageHistory.Repository(
                repository.id(),
                repository.name() == null ? RepositoryUrl.redact(repository.url()) : repository.name(),
                // Masked here, at the source of the trail, so the screen, the CSV and the PDF
                // built from it all carry the same safe form.
                RepositoryUrl.redact(repository.url()),
                repository.branch(),
                version,
                type,
                history.size(),
                history.stream().map(ScanView::createdAt).max(Comparator.naturalOrder()).orElse(null),
                issues.countByStateAndRepository(IssueState.OPEN.wireName(), repository.id()),
                events.countForRepository(repository.id(), TriageOrigin.REOPENING.wireName()));
    }

    private List<TriageHistory.Scan> scanRows(long repositoryId, int limit) {
        List<ScanView> history =
                scans.history(repositoryId, null, Math.clamp(limit, 1, MAX_SCANS));

        // **Everything the page needs, in three queries rather than three per scan.** The issues
        // and their decisions are fetched once for the whole page: asking per scan turns a
        // fifty-scan dossier into a hundred and fifty round trips, which is invisible on a demo
        // database and is the difference between a page and a timeout on a real one.
        Map<Long, List<ScanFindingView>> findingsByScan =
                scans.findingsOfScans(history.stream().map(ScanView::id).toList()).stream()
                        .collect(Collectors.groupingBy(ScanFindingView::scanId));

        Set<Long> issueIds = findingsByScan.values().stream()
                .flatMap(List::stream)
                .map(ScanFindingView::issueId)
                .filter(Objects::nonNull)
                .collect(Collectors.toSet());

        // A thousand issues per statement: two hundred scans of a large repository observe its whole
        // backlog, and one bind parameter per issue is refused by the PostgreSQL driver past 65,535. An
        // issue falls in one batch, so its decisions keep the query's order.
        Map<Long, IssueEntity> issuesById = new LinkedHashMap<>();
        Map<Long, List<TriageEventEntity>> decisionsByIssue = new LinkedHashMap<>();
        List<Long> observedIssues = List.copyOf(issueIds);
        for (List<Long> batch : Batches.of(observedIssues, ISSUE_BATCH)) {
            issues.findAllById(batch).forEach(issue -> issuesById.put(issue.getId(), issue));
            events.findForIssues(batch).forEach(event ->
                    decisionsByIssue.computeIfAbsent(event.getIssueId(), id -> new ArrayList<>()).add(event));
        }

        Map<Long, String> versionByScan = new LinkedHashMap<>();
        history.forEach(scan -> versionByScan.put(scan.id(), scan.version()));

        List<TriageHistory.Scan> rows = new ArrayList<>(history.size());
        for (ScanView scan : history) {
            List<TriageHistory.ObservedIssue> observed = new ArrayList<>();
            Set<Long> already = new HashSet<>();

            for (ScanFindingView finding : findingsByScan.getOrDefault(scan.id(), List.of())) {
                IssueEntity issue = finding.issueId() == null ? null : issuesById.get(finding.issueId());
                // One line per issue, not per finding: a scan reports the same issue once per
                // occurrence, and a trail listing it four times reads as four decisions to take.
                if (issue == null || !already.add(issue.getId()) || observed.size() >= MAX_FINDINGS) {
                    continue;
                }
                observed.add(observedOf(issue, decisionsByIssue.getOrDefault(issue.getId(), List.of()), versionByScan));
            }

            rows.add(new TriageHistory.Scan(
                    scan.id(),
                    scan.status(),
                    scan.branch(),
                    scan.version(),
                    scan.projectType(),
                    scan.createdAt(),
                    scan.durationMs(),
                    scan.findingsCount(),
                    scan.newIssuesCount(),
                    scan.resolvedIssuesCount(),
                    scan.error(),
                    List.copyOf(observed)));
        }
        return List.copyOf(rows);
    }

    private static TriageHistory.ObservedIssue observedOf(
            IssueEntity issue, List<TriageEventEntity> decisions, Map<Long, String> versionByScan) {

        return new TriageHistory.ObservedIssue(
                issue.getId(),
                issue.getType(),
                issue.getIdentifier(),
                issue.getSeverity(),
                issue.getPackageName(),
                issue.getPackageVersion(),
                issue.getFilePath(),
                issue.getState(),
                issue.getTriageStatus(),
                issue.getFirstSeenAt(),
                issue.getResolvedAt(),
                decisions.stream()
                        .map(event -> new TriageHistory.Decision(
                                event.getFromStatus(),
                                event.getToStatus(),
                                event.getJustification(),
                                event.getComment(),
                                event.getActor(),
                                event.getOrigin(),
                                event.getOccurredAt(),
                                event.getExpiresAt(),
                                event.getScanId(),
                                event.getScanId() == null ? null : versionByScan.get(event.getScanId()),
                                event.getPreviousResolvedAt(),
                                event.getRequestedStatus(),
                                event.getRuleId()))
                        .toList());
    }
}
