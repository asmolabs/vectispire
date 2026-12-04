package com.asmolabs.vectispire.core.issues;

import com.asmolabs.vectispire.common.domain.access.Visibility;
import com.asmolabs.vectispire.common.domain.issues.TriageOrigin;
import com.asmolabs.vectispire.common.domain.issues.TriageStatus;
import com.asmolabs.vectispire.common.domain.paging.RegisterCursor;
import com.asmolabs.vectispire.common.domain.targets.ScanTarget;
import com.asmolabs.vectispire.core.issues.persistence.IssueEntity;
import com.asmolabs.vectispire.core.issues.persistence.IssueRepository;
import com.asmolabs.vectispire.core.issues.persistence.TriageEventEntity;
import com.asmolabs.vectispire.core.issues.persistence.TriageEventRepository;
import com.asmolabs.vectispire.core.issues.persistence.TriageRuleEntity;
import com.asmolabs.vectispire.core.issues.persistence.TriageRuleRepository;
import com.asmolabs.vectispire.core.issues.persistence.RuleIssueCount;
import com.asmolabs.vectispire.common.domain.errors.NotFoundException;
import com.asmolabs.vectispire.common.domain.issues.TriageRuleState;
import com.asmolabs.vectispire.common.domain.paging.Batches;
import com.asmolabs.vectispire.core.access.RowVisibility;
import com.asmolabs.vectispire.core.access.VisibilityService;
import com.asmolabs.vectispire.core.targets.SolutionQueryService;
import com.asmolabs.vectispire.core.targets.TargetNaming;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Collectors;
import org.springframework.data.domain.Limit;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * What somebody decided not to fix, and under what terms.
 *
 * <p><b>Assembled here rather than in the controller because it has two readers.</b> The route
 * serves the screen; the evidence bundle seals the same rows into an archive an assessor opens
 * months later. Two callers building the register separately is how the two drift, and a register
 * that disagrees with the export of itself is worse than either alone.
 *
 * <p>The narrative — why the register exists, what it deliberately omits — is on the controller,
 * where somebody reading the API finds it.
 */
@Service
public class ExceptionsRegisterService {

    /** Past this, a register is exported rather than read. */
    public static final int MAX_ENTRIES = 500;

    /** The origin {@code IssueTriageService} writes for a periodic review. */
    private static final String REVIEW = TriageOrigin.REVIEW.wireName();

    /**
     * The decisions that are exceptions: granted — a clearance or an accepted risk (decision 0041) — and
     * awaiting a second pair of eyes.
     */
    private static final List<String> DECISIONS = List.of(TriageStatus.NOT_AFFECTED.wireName(),
            TriageStatus.WILL_NOT_FIX.wireName(), TriageStatus.PENDING_APPROVAL.wireName());

    /** What {@code granted} counts: both settled exceptions. */
    private static final List<String> GRANTED =
            List.of(TriageStatus.NOT_AFFECTED.wireName(), TriageStatus.WILL_NOT_FIX.wireName());

    private final TriageEventRepository events;
    private final IssueRepository issues;
    private final TargetNaming naming;
    private final Clock clock;
    private final TriageRuleRepository rules;
    private final SolutionQueryService projects;

    public ExceptionsRegisterService(
            TriageEventRepository events,
            IssueRepository issues,
            TargetNaming naming,
            Clock clock,
            TriageRuleRepository rules,
            SolutionQueryService projects) {
        this.events = events;
        this.issues = issues;
        this.naming = naming;
        this.clock = clock;
        this.rules = rules;
        this.projects = projects;
    }

    /**
     * @param lapsed the expiry has passed and nothing has been decided since
     * @param origin who made the decision — a person, or a rule that applied it
     * @param lastReviewedAt when somebody last revisited this exception and left it standing, or
     *     null when nobody has since it was granted. <b>Null is the interesting value</b>
     * @param lastReviewedBy who did
     * @param targetKind {@code REPOSITORY} or {@code CONTAINER}; null, with {@code targetId} and
     *     {@code targetName}, for an issue that names no target — listed to whole-estate readers only
     * @param requestedStatus on a request awaiting approval, the status it asks for — {@code not_affected},
     *     {@code will_not_fix} or {@code fixed}; null otherwise, and on a request queued before it was
     *     recorded. Without it a queued acceptance, a queued clearance and a queued fix read alike
     * @param ruleId the standing triage rule whose decision the issue carries (decision 0050), listed among
     *     {@link Register#rules} as one exception; null on an exception a person decided
     */
    public record ExceptionEntry(
            @JsonProperty("issue_id") Long issueId,
            String identifier,
            String severity,
            @JsonProperty("target_kind") String targetKind,
            @JsonProperty("target_id") Long targetId,
            @JsonProperty("target_name") String targetName,
            String decision,
            @JsonProperty("requested_status") String requestedStatus,
            String justification,
            String comment,
            String actor,
            String origin,
            @JsonProperty("decided_at") Instant decidedAt,
            @JsonProperty("expires_at") Instant expiresAt,
            boolean lapsed,
            @JsonProperty("last_reviewed_at") Instant lastReviewedAt,
            @JsonProperty("last_reviewed_by") String lastReviewedBy,
            @io.swagger.v3.oas.annotations.media.Schema(types = {"integer", "null"}, format = "int64",
                    description = "The standing triage rule whose decision the issue carries; null when a person decided.")
                    @JsonProperty("rule_id") Long ruleId) {}

    /**
     * A standing triage rule as one exception of the register (decision 0050 §4): one decision, approved once,
     * standing for every issue it settled. Each of those issues is listed too, naming the rule.
     *
     * @param issues how many issues carry the rule's decision now
     * @param state {@code active}, {@code pending_approval}, or {@code retired} while issues still carry it
     */
    public record RuleException(
            @JsonProperty("rule_id") Long ruleId,
            String state,
            @JsonProperty("finding_type") String findingType,
            @io.swagger.v3.oas.annotations.media.Schema(types = {"string", "null"}) String identifier,
            @JsonProperty("path_glob") String pathGlob,
            @io.swagger.v3.oas.annotations.media.Schema(types = {"integer", "null"}, format = "int64")
                    @JsonProperty("repository_id") Long repositoryId,
            @io.swagger.v3.oas.annotations.media.Schema(types = {"integer", "null"}, format = "int64")
                    @JsonProperty("project_id") Long projectId,
            String decision,
            @io.swagger.v3.oas.annotations.media.Schema(types = {"string", "null"}) String justification,
            String comment,
            @JsonProperty("proposed_by") String proposedBy,
            @io.swagger.v3.oas.annotations.media.Schema(types = {"string", "null"})
                    @JsonProperty("approved_by") String approvedBy,
            @io.swagger.v3.oas.annotations.media.Schema(types = {"string", "null"}, format = "date-time")
                    @JsonProperty("approved_at") Instant approvedAt,
            @JsonProperty("expires_at") Instant expiresAt,
            long issues) {}

    /**
     * @param granted exemptions in force
     * @param awaitingApproval requested, not yet granted — the four-eyes queue
     * @param lapsed granted, expired, and not revisited. <b>The figure worth acting on</b>
     * @param neverReviewed granted and never revisited since. The figure an assessment asks for
     * @param nextCursor where the next page starts, or null at the end of the register. Taken
     *     from the rows <b>read</b>, never from the rows returned — see {@link #register}
     * @param rules the standing triage rules, each one exception standing for its issues (decision 0050 §4):
     *     on the first page only — a later page would list them again — and only those whose scope the
     *     caller sees whole, since a rule's count covers every target of its scope
     */
    public record Register(
            List<ExceptionEntry> entries,
            long granted,
            @JsonProperty("awaiting_approval") long awaitingApproval,
            long lapsed,
            @JsonProperty("never_reviewed") long neverReviewed,
            @JsonProperty("next_cursor") String nextCursor,
            List<RuleException> rules) {}

    /**
     * The register, newest first, narrowed to what the caller may see.
     *
     * <p><b>A restricted reader's page is read within its targets</b>, in the query. It was read
     * whole and filtered afterwards by {@code permits}, and the cursor — taken from the last row read
     * — then named an exception the reader could not see: paging one row at a time, a reader of one
     * repository read the instant and the issue id of every risk acceptance in the estate. The rows
     * read are now the reader's own, so the cursor can name nothing else; {@code permits} stays, as
     * the second lock it was.
     *
     * <p><b>The cursor is still taken from the rows read</b>, never from those returned: a cursor drawn
     * from the visible rows would be absent on a page the second lock emptied, the client would stop,
     * and the register would have ended early for the reader least able to tell.
     *
     * @param limit how many decisions to read; clamped to {@link #MAX_ENTRIES}
     * @param cursor where to continue, or null to start at the newest
     * @param allowed the caller's allowance
     */
    @Transactional(readOnly = true)
    public Register register(int limit, String cursor, Visibility allowed) {
        int capped = Math.clamp(limit, 1, MAX_ENTRIES);
        List<IssueEntity> excepted = read(allowed, RegisterCursor.parse(cursor)
                .flatMap(from -> asId(from.id()).map(id -> new RegisterCursor(from.at(), String.valueOf(id)))), capped);

        Map<Long, List<TriageEventEntity>> history = events
                .findForIssues(excepted.stream().map(IssueEntity::getId).toList())
                .stream()
                .collect(Collectors.groupingBy(TriageEventEntity::getIssueId));

        List<Long> repoIds = excepted.stream()
                .map(IssueEntity::getRepoId)
                .filter(Objects::nonNull)
                .distinct()
                .toList();
        List<Long> containerIds = excepted.stream()
                .map(IssueEntity::getContainerId)
                .filter(Objects::nonNull)
                .distinct()
                .toList();
        TargetNaming.Names names = naming.forIds(repoIds, containerIds);

        Instant now = clock.instant();
        List<ExceptionEntry> entries = excepted.stream()
                .map(issue -> entry(
                        issue, history.getOrDefault(issue.getId(), List.of()), names, allowed, now))
                .filter(Objects::nonNull)
                .toList();

        return new Register(
                entries,
                entries.stream()
                        .filter(entry -> GRANTED.contains(entry.decision()))
                        .count(),
                entries.stream()
                        .filter(entry -> TriageStatus.PENDING_APPROVAL.wireName().equals(entry.decision()))
                        .count(),
                entries.stream().filter(ExceptionEntry::lapsed).count(),
                entries.stream().filter(entry -> entry.lastReviewedAt() == null).count(),
                nextCursor(excepted, capped),
                cursor == null || cursor.isBlank() ? ruleExceptions(allowed) : List.of());
    }

    /** Rules per count: far under every engine's bind-parameter ceiling. */
    private static final int RULE_BATCH = 1_000;

    /**
     * The rules that are exceptions now: active ones, ones waiting for their second person, and retired ones
     * whose issues still carry their decision — each with how many do, newest first, as far as the caller sees
     * their scope whole.
     */
    private List<RuleException> ruleExceptions(Visibility allowed) {
        List<TriageRuleEntity> candidates = rules.findAllByOrderByIdDesc().stream()
                .filter(rule -> TriageRuleState.ACTIVE.wireName().equals(rule.getState())
                        || TriageRuleState.PENDING_APPROVAL.wireName().equals(rule.getState())
                        || TriageRuleState.RETIRED.wireName().equals(rule.getState()))
                .filter(rule -> seesWholeScope(rule, allowed))
                .toList();
        Map<Long, Long> counts = new java.util.HashMap<>();
        for (List<Long> batch : Batches.of(candidates.stream().map(TriageRuleEntity::getId).toList(), RULE_BATCH)) {
            for (RuleIssueCount count : issues.countByTriageRules(batch)) {
                counts.put(count.getRuleId(), count.getIssues());
            }
        }
        return candidates.stream()
                .filter(rule -> !TriageRuleState.RETIRED.wireName().equals(rule.getState())
                        || counts.getOrDefault(rule.getId(), 0L) > 0)
                .map(rule -> new RuleException(
                        rule.getId(),
                        rule.getState(),
                        rule.getFindingType(),
                        rule.getIdentifier(),
                        rule.getPathGlob(),
                        rule.getRepositoryId(),
                        rule.getProjectId(),
                        rule.getStatus(),
                        rule.getJustification(),
                        rule.getComment(),
                        rule.getProposedBy(),
                        rule.getApprovedBy(),
                        rule.getApprovedAt(),
                        rule.getExpiresAt(),
                        counts.getOrDefault(rule.getId(), 0L)))
                .toList();
    }

    /**
     * Whether the caller sees every target the rule's count covers: a repository it sees, or a project whose every
     * target it sees. A count over a project seen in part would tell a restricted reader how many settled
     * exceptions sit on the targets hidden from it.
     */
    private boolean seesWholeScope(TriageRuleEntity rule, Visibility allowed) {
        if (allowed instanceof Visibility.Everything) {
            return true;
        }
        if (rule.getRepositoryId() != null) {
            return allowed.permits(new ScanTarget.Repository(rule.getRepositoryId()));
        }
        Optional<SolutionQueryService.ProjectMembers> members = projects.members(rule.getProjectId());
        try {
            RowVisibility.requireEveryTargetOfProject(rule.getProjectId(),
                    members.map(SolutionQueryService.ProjectMembers::name),
                    members.map(SolutionQueryService.ProjectMembers::repositoryIds).orElse(List.of()),
                    members.map(SolutionQueryService.ProjectMembers::targets).orElse(List.of()),
                    new VisibilityService.Allowance(allowed, java.util.Set.of()));
            return true;
        } catch (NotFoundException hidden) {
            return false;
        }
    }

    /**
     * Where the next page starts, or nothing when this one reached the end.
     *
     * <p>A short read exhausts the register; a full one may not, and the cursor names the last row
     * <em>read</em> — for a restricted reader, one of its own targets' (see {@link #read}).
     *
     * <p>A row with no triage instant cannot be pointed at, and does not need to be: it sorts last
     * under {@code desc}, so it only ever appears on a final page — and a final page is short,
     * which is precisely when no cursor is issued.
     */
    private static String nextCursor(List<IssueEntity> read, int limit) {
        if (read.size() < limit) {
            return null;
        }
        IssueEntity last = read.getLast();
        return last.getTriagedAt() == null
                ? null
                : new RegisterCursor(last.getTriagedAt(), String.valueOf(last.getId())).encoded();
    }

    /**
     * The rows of a page: the whole register for a reader who sees everything, and only the targets a
     * restricted reader may see otherwise — so that the cursor, taken from the last row read, never names
     * an exception the reader could not have been shown.
     */
    private List<IssueEntity> read(Visibility allowed, Optional<RegisterCursor> after, int limit) {
        if (allowed instanceof Visibility.Everything) {
            return after.map(from -> issues.findWithExceptionAfter(
                            DECISIONS, from.at(), Long.parseLong(from.id()), Limit.of(limit)))
                    .orElseGet(() -> issues.findWithException(DECISIONS, Limit.of(limit)));
        }
        Visibility.Only only = (Visibility.Only) allowed;
        List<Long> repoIds = new java.util.ArrayList<>(List.of(NO_TARGET));
        List<Long> containerIds = new java.util.ArrayList<>(List.of(NO_TARGET));
        for (ScanTarget target : only.targets()) {
            switch (target) {
                case ScanTarget.Repository repository -> repoIds.add(repository.id());
                case ScanTarget.Container container -> containerIds.add(container.id());
            }
        }
        return after.map(from -> issues.findWithExceptionAfterWithin(
                        DECISIONS, repoIds, containerIds, from.at(), Long.parseLong(from.id()), Limit.of(limit)))
                .orElseGet(() -> issues.findWithExceptionWithin(DECISIONS, repoIds, containerIds, Limit.of(limit)));
    }

    /** An identifier no target has, so that neither list is ever empty: `in ()` is not valid everywhere. */
    private static final long NO_TARGET = -1L;

    private static Optional<Long> asId(String value) {
        try {
            return Optional.of(Long.parseLong(value));
        } catch (NumberFormatException unreadable) {
            return Optional.empty();
        }
    }

    /**
     * One row, or nothing when the caller may not see the issue it describes.
     *
     * <p>Narrowed here as well as in the query, by {@code permits} — the single implementation of
     * that question, kept as the second lock.
     *
     * <p><b>The decision fields come from the issue, the dates from its history.</b> The issue
     * carries the exception as it stands now; the history says when it was granted and when it was
     * last revisited. Reading the decision from the history instead — which is what the first
     * version did — is what produced a register listing exceptions that had since been withdrawn.
     */
    private static ExceptionEntry entry(
            IssueEntity issue,
            List<TriageEventEntity> history,
            TargetNaming.Names names,
            Visibility allowed,
            Instant now) {

        // The issue's own reading, which answers null for an issue with neither column. Built here as
        // "a repository, else a container", it unboxed a null container id and one such row answered
        // the whole register — the screen, every review's response, the evidence bundle — with a 500.
        // A null target is listed for a reader of the whole estate and refused to a restricted one.
        ScanTarget target = issue.target();
        if (!allowed.permits(target)) {
            return null;
        }

        // Oldest first, so the last match of each kind is the current one.
        TriageEventEntity granted = null;
        TriageEventEntity reviewed = null;
        for (TriageEventEntity event : history) {
            if (REVIEW.equals(event.getOrigin())) {
                reviewed = event;
            } else if (TriageOrigin.REOPENING.wireName().equals(event.getOrigin())) {
                // A reopening keeps a `not_affected` as it was, so its entry ends on the exception's
                // status — and read as the grant, it would date the exception to the day a scanner saw
                // the package again and name no one for it. Nobody granted anything that day.
                continue;
            } else if (issue.getTriageStatus() != null
                    && issue.getTriageStatus().equals(event.getToStatus())) {
                granted = event;
            }
        }

        boolean lapsed = issue.getTriageExpiresAt() != null && issue.getTriageExpiresAt().isBefore(now);
        return new ExceptionEntry(
                issue.getId(),
                issue.getIdentifier(),
                issue.getSeverity(),
                switch (target) {
                    case ScanTarget.Repository ignored -> "REPOSITORY";
                    case ScanTarget.Container ignored -> "CONTAINER";
                    case null -> null;
                },
                switch (target) {
                    case ScanTarget.Repository repository -> repository.id();
                    case ScanTarget.Container container -> container.id();
                    case null -> null;
                },
                // Null rather than "deleted target": nothing was deleted, there was never a target.
                target == null ? null : names.of(issue.getRepoId(), issue.getContainerId()),
                issue.getTriageStatus(),
                issue.getTriageRequestedStatus(),
                issue.getTriageJustification(),
                issue.getTriageComment(),
                issue.getTriagedBy(),
                granted == null ? null : granted.getOrigin(),
                issue.getTriagedAt(),
                issue.getTriageExpiresAt(),
                lapsed,
                reviewed == null ? null : reviewed.getOccurredAt(),
                reviewed == null ? null : reviewed.getActor(),
                issue.getTriageRuleId());
    }
}
