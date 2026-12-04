package com.asmolabs.vectispire.core.issues;

import com.asmolabs.vectispire.common.domain.access.Visibility;
import com.asmolabs.vectispire.common.domain.audit.AuditOperation;
import com.asmolabs.vectispire.common.domain.errors.InvalidInputException;
import com.asmolabs.vectispire.common.domain.errors.NotFoundException;
import com.asmolabs.vectispire.common.domain.issues.FindingType;
import com.asmolabs.vectispire.common.domain.issues.IssueState;
import com.asmolabs.vectispire.common.domain.issues.PathGlob;
import com.asmolabs.vectispire.common.domain.issues.Triage;
import com.asmolabs.vectispire.common.domain.issues.TriageRuleState;
import com.asmolabs.vectispire.common.domain.issues.TriageRuleTerms;
import com.asmolabs.vectispire.common.domain.issues.TriageStatus;
import com.asmolabs.vectispire.common.domain.settings.Setting;
import com.asmolabs.vectispire.common.domain.siem.SecurityEventType;
import com.asmolabs.vectispire.common.domain.targets.ScanTarget;
import com.asmolabs.vectispire.common.domain.users.Role;
import com.asmolabs.vectispire.core.access.ApproverIndependence;
import com.asmolabs.vectispire.core.access.RowVisibility;
import com.asmolabs.vectispire.core.access.UserView;
import com.asmolabs.vectispire.core.access.VisibilityService;
import com.asmolabs.vectispire.core.audit.AuditLogService;
import com.asmolabs.vectispire.core.issues.persistence.IssueEntity;
import com.asmolabs.vectispire.core.issues.persistence.IssueRepository;
import com.asmolabs.vectispire.core.issues.persistence.TriageRuleEntity;
import com.asmolabs.vectispire.core.issues.persistence.TriageRuleRepository;
import com.asmolabs.vectispire.core.settings.SettingsService;
import com.asmolabs.vectispire.core.targets.SolutionQueryService;
import com.asmolabs.vectispire.core.targets.TargetCatalog;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.data.domain.Limit;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Standing triage rules: proposing one, approving or refusing it, retiring or revoking it, previewing what it
 * would have matched, and marking it lapsed when its review date comes (decision 0050).
 *
 * <p><b>A rule is approved like the decision it repeats</b> (§3): a settling decision about every future finding
 * it matches. Under four-eyes, a rule proposed by somebody who cannot approve waits for an approver who sees its
 * scope — never the proposer, never an account the proposer administered within the independence window. With
 * four-eyes off, its proposer activates it, as a manual triage would settle directly. <b>A {@code secret} rule
 * always takes two people</b>, whatever the setting (§5). The platform governor proposes and approves nothing: it
 * decides the rules the others act under and takes no triage decision under them.
 *
 * <p><b>The scope is authorized, not the role</b>, here and not in the route: a rule over a repository is the
 * caller's when the repository is visible; a rule over a project is read by a caller who sees the project, and
 * changed only by one who sees <em>every</em> target filed in it — proposing, approving or revoking a rule
 * decides issues on each of them, and nobody decides on targets they cannot see. A rule whose scope the caller
 * may not see does not exist for them: "Triage rule not found.", the words of an absent one.
 *
 * <p><b>Writes, then the audit entry</b>, as everywhere: the entry opens its own transaction and is written after
 * the gesture commits, so it never records what rolled back and never holds the chain's lock beside a write.
 */
@Service
public class TriageRuleService {

    /** The one sentence a refused rule gets — absent, or its scope hidden from the caller. */
    private static final String RULE_NOT_FOUND = "Triage rule not found.";

    /** The preview's ceiling, as the backlog page's and the bulk triage's: what a person can read and then decide. */
    public static final int MAX_MATCHES = IssueQueryService.MAX_PAGE_SIZE;

    /** Candidates read per statement while the preview walks a target's backlog. */
    private static final int MATCH_PAGE = 1_000;

    private final TriageRuleRepository rules;
    private final IssueRepository issues;
    private final IssueTriageService triage;
    private final TargetCatalog targets;
    private final SolutionQueryService projects;
    private final SettingsService settings;
    private final ApproverIndependence independence;
    private final AuditLogService audit;
    private final TransactionTemplate transactions;
    private final Clock clock;

    public TriageRuleService(
            TriageRuleRepository rules,
            IssueRepository issues,
            IssueTriageService triage,
            TargetCatalog targets,
            SolutionQueryService projects,
            SettingsService settings,
            ApproverIndependence independence,
            AuditLogService audit,
            TransactionTemplate transactions,
            Clock clock) {
        this.rules = rules;
        this.issues = issues;
        this.triage = triage;
        this.targets = targets;
        this.projects = projects;
        this.settings = settings;
        this.independence = independence;
        this.audit = audit;
        this.transactions = transactions;
        this.clock = clock;
    }

    /**
     * Who acts, what they may see, and where the request came from for the audit trail. Always an account: the
     * rule routes accept no integration key, since a rule is a person's judgement.
     */
    public record Caller(UserView user, VisibilityService.Allowance allowance, String ipAddress, String userAgent) {}

    /**
     * A proposal as the request spells it.
     *
     * @param repositoryId and {@code projectId}: exactly one, the rule's scope
     */
    public record Proposal(
            String type,
            String identifier,
            String path,
            String tool,
            String status,
            String justification,
            String comment,
            Instant expiresAt,
            Long repositoryId,
            Long projectId) {}

    /**
     * The open issues under review a rule would have matched, for a person to read before deciding them through
     * the bulk triage, under their own name — the rule never applies to an issue that already exists (§6).
     *
     * @param truncated more matched than {@link TriageRuleService#MAX_MATCHES}: the list is the first of them by id
     */
    public record Matches(long ruleId, List<IssueView> issues, boolean truncated) {}

    // ------------------------------------------------------------------ reads

    /**
     * The rules the caller may see, newest first, in one state or all of them.
     *
     * @param state a {@code TriageRuleState} wire name, or null or blank for every state
     */
    public List<TriageRuleView> list(String state, Caller caller) {
        Optional<TriageRuleState> wanted = Optional.empty();
        if (state != null && !state.isBlank()) {
            wanted = Optional.of(TriageRuleState.fromWireName(state.strip()).orElseThrow(() -> new InvalidInputException(
                    "Unknown rule state: " + Arrays.stream(TriageRuleState.values()).map(TriageRuleState::wireName)
                            .collect(Collectors.joining(", ")) + ".")));
        }
        String filter = wanted.map(TriageRuleState::wireName).orElse(null);
        Map<Long, Boolean> seenProjects = new HashMap<>();
        return rules.findAllByOrderByIdDesc().stream()
                .filter(rule -> filter == null || filter.equals(rule.getState()))
                .filter(rule -> seesScope(rule, caller.allowance(), seenProjects))
                .map(TriageRuleView::of)
                .toList();
    }

    /** One rule, or "Triage rule not found." for absent and hidden alike. */
    public TriageRuleView get(long id, Caller caller) {
        return TriageRuleView.of(readable(id, caller));
    }

    /**
     * The open issues under review the rule would have matched, within what the caller sees — at most {@link
     * #MAX_MATCHES}, by id. A list to read, never a decision: settling them is the bulk triage's, by a person.
     */
    public Matches matches(long id, Caller caller) {
        TriageRuleEntity rule = readable(id, caller);
        Optional<TriageRuleTerms.Match> match = matchOf(rule);
        if (match.isEmpty()) {
            return new Matches(rule.getId(), List.of(), false);
        }
        List<IssueView> found = new ArrayList<>();
        boolean truncated = false;
        for (ScanTarget target : visibleTargetsOf(rule, caller.allowance())) {
            long after = 0L;
            while (!truncated) {
                List<IssueEntity> page = candidates(target, rule.getFindingType(), after);
                if (page.isEmpty()) {
                    break;
                }
                for (IssueEntity issue : page) {
                    if (!match.get().matches(new TriageRuleTerms.Candidate(
                            issue.getType(), issue.getIdentifier(), issue.getFilePath(), issue.getTool()))) {
                        continue;
                    }
                    if (found.size() == MAX_MATCHES) {
                        truncated = true;
                        break;
                    }
                    found.add(IssueView.of(issue));
                }
                after = page.getLast().getId();
            }
        }
        return new Matches(rule.getId(), List.copyOf(found), truncated);
    }

    // ------------------------------------------------------------------ gestures

    /**
     * Proposes a rule. Active at once when one person may settle alone and the rule is not about secrets;
     * waiting for a second person otherwise.
     *
     * @throws AccessDeniedException for the platform governor
     * @throws InvalidInputException for anything the rule may not say ({@link TriageRuleTerms#validate})
     * @throws NotFoundException a repository or project that does not exist or that the caller does not see whole
     */
    public TriageRuleView propose(Proposal proposal, Caller caller) {
        requireNotGovernor(caller, "Proposing a standing triage rule");
        Instant now = clock.instant();
        TriageRuleTerms.Terms terms = TriageRuleTerms.validate(new TriageRuleTerms.Proposal(
                proposal.type(), proposal.identifier(), proposal.path(), proposal.tool(), proposal.status(),
                proposal.justification(), proposal.comment(), proposal.expiresAt()), now);
        requireScope(proposal.repositoryId(), proposal.projectId(), caller.allowance());

        boolean activeNow = !terms.alwaysTakesTwoPeople() && approvesAlone(caller);
        TriageRuleEntity saved = written(() -> transactions.execute(status -> {
            TriageRuleEntity rule = new TriageRuleEntity();
            rule.setState((activeNow ? TriageRuleState.ACTIVE : TriageRuleState.PENDING_APPROVAL).wireName());
            rule.setFindingType(terms.match().type().wireName());
            rule.setIdentifier(terms.match().identifier());
            rule.setPathGlob(terms.match().path().pattern());
            rule.setTool(terms.match().tool());
            rule.setRepositoryId(proposal.repositoryId());
            rule.setProjectId(proposal.projectId());
            rule.setStatus(terms.decision().status().wireName());
            rule.setJustification(terms.decision().justification() == null
                    ? null : terms.decision().justification().wireName());
            rule.setComment(terms.decision().comment());
            rule.setExpiresAt(terms.decision().expiresAt());
            rule.setProposedBy(caller.user().username());
            rule.setProposedById(caller.user().id());
            rule.setProposedAt(now);
            if (activeNow) {
                rule.setApprovedBy(caller.user().username());
                rule.setApprovedAt(now);
            }
            return rules.saveAndFlush(rule);
        }));

        AuditLogService.Record entry = entry(caller, AuditOperation.TRIAGE_RULE_PROPOSED, saved,
                "Standing triage rule " + saved.getId() + " proposed: " + describe(saved)
                        + (activeNow ? " — active at once" : " — waiting for a second person"));
        // Active at once is an activation, and the SOC hears of it as of an approval.
        audit.record(activeNow ? entry.signalling(SecurityEventType.TRIAGE_RULE_ACTIVATED) : entry);
        return TriageRuleView.of(saved);
    }

    /**
     * Grants a rule as proposed: it is active from now on. Never by its proposer, nor — under four-eyes, and for a
     * secret rule whatever the setting — by an account the proposer administered within the window, or that
     * administered the proposer's.
     *
     * @throws AccessDeniedException for the platform governor, and for a role that approves no triage
     */
    public TriageRuleView approve(long id, Caller caller) {
        requireNotGovernor(caller, "Approving a standing triage rule");
        if (!Role.of(caller.user().role()).map(Role::canApproveTriage).orElse(false)) {
            throw new AccessDeniedException("Approving a standing triage rule takes a role that approves triage.");
        }
        Instant now = clock.instant();
        TriageRuleEntity approved = written(() -> transactions.execute(status -> {
            TriageRuleEntity rule = changeable(id, caller);
            requireState(rule, TriageRuleState.PENDING_APPROVAL, "Only a rule waiting for approval can be approved.");
            if (isProposer(rule, caller)) {
                throw new InvalidInputException("Four-eyes approval: this rule was proposed by " + rule.getProposedBy()
                        + ", so it has to be approved by somebody else.");
            }
            boolean secret = FindingType.SECRET.wireName().equals(rule.getFindingType());
            if (rule.getProposedById() != null) {
                if (secret) {
                    // Nobody activates a secret rule alone, so the question goes both ways here: did either
                    // hold the other's account in their hands recently?
                    independence.requireIndependentOfAuthors(
                            List.of(new ApproverIndependence.Author(rule.getProposedById(), rule.getProposedBy())),
                            caller.user().id(), true);
                } else {
                    independence.require(rule.getProposedById(), rule.getProposedBy(), caller.user().id());
                }
            }
            if (!rule.getExpiresAt().isAfter(now)) {
                throw new TriageRuleConflictException("This rule's review date has passed: it can no longer be "
                        + "approved. Propose it again with a new date.", TriageRuleConflictException.STATE);
            }
            rule.setState(TriageRuleState.ACTIVE.wireName());
            rule.setApprovedBy(caller.user().username());
            rule.setApprovedAt(now);
            return rules.saveAndFlush(rule);
        }));
        audit.record(entry(caller, AuditOperation.TRIAGE_RULE_APPROVED, approved,
                "Standing triage rule " + approved.getId() + " approved as proposed by " + approved.getProposedBy()
                        + ": " + describe(approved)));
        return TriageRuleView.of(approved);
    }

    /**
     * Turns a waiting rule down — by an approver, or by its proposer withdrawing it. It never applied to anything.
     *
     * @throws AccessDeniedException for the platform governor, and for a caller who is neither an approver nor
     *     the proposer
     */
    public TriageRuleView refuse(long id, String reason, Caller caller) {
        requireNotGovernor(caller, "Refusing a standing triage rule");
        String why = boundedReason(reason);
        Instant now = clock.instant();
        TriageRuleEntity refused = written(() -> transactions.execute(status -> {
            TriageRuleEntity rule = changeable(id, caller);
            requireState(rule, TriageRuleState.PENDING_APPROVAL, "Only a rule waiting for approval can be refused.");
            boolean approver = Role.of(caller.user().role()).map(Role::canApproveTriage).orElse(false);
            if (!approver && !isProposer(rule, caller)) {
                throw new AccessDeniedException(
                        "Refusing a standing triage rule takes a role that approves triage, or being its proposer.");
            }
            end(rule, TriageRuleState.REFUSED, caller.user().username(), now, why);
            return rules.saveAndFlush(rule);
        }));
        audit.record(entry(caller, AuditOperation.TRIAGE_RULE_REFUSED, refused,
                "Standing triage rule " + refused.getId() + " refused" + reasonSuffix(why) + ": " + describe(refused)));
        return TriageRuleView.of(refused);
    }

    /**
     * Stops an active rule: it decides nothing new from now on, and the issues it settled keep their decision
     * until their own review date — the rule's, which each took.
     */
    public TriageRuleView retire(long id, String reason, Caller caller) {
        requireNotGovernor(caller, "Retiring a standing triage rule");
        String why = boundedReason(reason);
        Instant now = clock.instant();
        TriageRuleEntity retired = written(() -> transactions.execute(status -> {
            TriageRuleEntity rule = changeable(id, caller);
            requireState(rule, TriageRuleState.ACTIVE, "Only an active rule can be retired.");
            end(rule, TriageRuleState.RETIRED, caller.user().username(), now, why);
            return rules.saveAndFlush(rule);
        }));
        audit.record(entry(caller, AuditOperation.TRIAGE_RULE_RETIRED, retired,
                "Standing triage rule " + retired.getId() + " retired" + reasonSuffix(why)
                        + "; the issues it settled keep their decision until their review date: " + describe(retired)));
        return TriageRuleView.of(retired);
    }

    /**
     * Withdraws a rule, active or retired: it decides nothing new, and every issue still carrying its decision goes
     * back under review now, each with a {@code review} entry naming the rule and the person who revoked it — the
     * rule's state and its issues in one transaction.
     */
    public TriageRuleView revoke(long id, String reason, Caller caller) {
        requireNotGovernor(caller, "Revoking a standing triage rule");
        String why = boundedReason(reason);
        Instant now = clock.instant();
        int[] returned = new int[1];
        TriageRuleEntity revoked = written(() -> transactions.execute(status -> {
            TriageRuleEntity rule = changeable(id, caller);
            TriageRuleState state = TriageRuleState.fromWireName(rule.getState()).orElse(null);
            if (state != TriageRuleState.ACTIVE && state != TriageRuleState.RETIRED) {
                throw new TriageRuleConflictException("Only an active or a retired rule can be revoked: this one is "
                        + rule.getState() + ".", TriageRuleConflictException.STATE);
            }
            end(rule, TriageRuleState.REVOKED, caller.user().username(), now, why);
            TriageRuleEntity saved = rules.saveAndFlush(rule);
            returned[0] = triage.withdrawRuleDecisions(rule.getId(), caller.user().username(),
                    "Standing rule " + rule.getId() + " revoked" + reasonSuffix(why), now);
            return saved;
        }));
        audit.record(entry(caller, AuditOperation.TRIAGE_RULE_REVOKED, revoked,
                "Standing triage rule " + revoked.getId() + " revoked" + reasonSuffix(why) + "; " + returned[0]
                        + " issue" + (returned[0] == 1 ? "" : "s") + " back under review: " + describe(revoked)));
        return TriageRuleView.of(revoked);
    }

    /**
     * Marks lapsed every rule — active, or still waiting — whose review date has come, from the maintenance turn.
     * Its issues come back under review through {@link IssueTriageService#expireStale}, which they reach the same
     * hour: each took the rule's date as its own. Audited with no actor, like any lapse; not signalled, since
     * nothing was decided.
     *
     * @return the rules marked lapsed
     */
    public List<Long> lapseDue() {
        Instant now = clock.instant();
        List<TriageRuleEntity> lapsed = transactions.execute(status -> {
            List<TriageRuleEntity> due = rules.findByStateInAndExpiresAtLessThanEqual(
                    List.of(TriageRuleState.ACTIVE.wireName(), TriageRuleState.PENDING_APPROVAL.wireName()), now);
            for (TriageRuleEntity rule : due) {
                end(rule, TriageRuleState.LAPSED, null, now, "Its review date passed.");
            }
            return rules.saveAllAndFlush(due);
        });
        for (TriageRuleEntity rule : lapsed) {
            audit.record(AuditLogService.Record.of(AuditOperation.TRIAGE_RULE_LAPSED, String.valueOf(rule.getId()),
                    "Standing triage rule " + rule.getId() + " lapsed: its review date passed; the issues it settled "
                            + "come back under review: " + describe(rule), null));
        }
        return lapsed.stream().map(TriageRuleEntity::getId).toList();
    }

    // ------------------------------------------------------------------ scope

    /**
     * A rule the caller may read: one whose scope it sees — the repository, or the project as the solutions tree
     * shows it. "Triage rule not found." otherwise, and for an absent one.
     */
    private TriageRuleEntity readable(long id, Caller caller) {
        TriageRuleEntity rule = rules.findById(id).orElse(null);
        if (rule == null || !seesScope(rule, caller.allowance(), new HashMap<>())) {
            throw new NotFoundException(RULE_NOT_FOUND);
        }
        return rule;
    }

    /**
     * A rule the caller may change: one whose scope it sees whole — the repository, or every target filed in the
     * project now. A gesture on a rule decides on each of them.
     */
    private TriageRuleEntity changeable(long id, Caller caller) {
        TriageRuleEntity rule = rules.findById(id).orElse(null);
        if (rule == null || !seesWholeScope(rule, caller.allowance())) {
            throw new NotFoundException(RULE_NOT_FOUND);
        }
        return rule;
    }

    private boolean seesScope(TriageRuleEntity rule, VisibilityService.Allowance allowance, Map<Long, Boolean> seenProjects) {
        if (allowance.visibility() instanceof Visibility.Everything) {
            return true;
        }
        if (rule.getRepositoryId() != null) {
            return allowance.visibility().permits(new ScanTarget.Repository(rule.getRepositoryId()));
        }
        return rule.getProjectId() != null && seenProjects.computeIfAbsent(rule.getProjectId(), projectId -> {
            try {
                projects.visibleProject(projectId, allowance);
                return true;
            } catch (NotFoundException hidden) {
                return false;
            }
        });
    }

    private boolean seesWholeScope(TriageRuleEntity rule, VisibilityService.Allowance allowance) {
        if (allowance.visibility() instanceof Visibility.Everything) {
            return true;
        }
        if (rule.getRepositoryId() != null) {
            return allowance.visibility().permits(new ScanTarget.Repository(rule.getRepositoryId()));
        }
        try {
            requireWholeProject(rule.getProjectId(), allowance);
            return true;
        } catch (NotFoundException hidden) {
            return false;
        }
    }

    /**
     * The scope a proposal names: exactly one, existing, and seen whole — "Repository not found." or "Project not
     * found." otherwise, absent and hidden alike.
     */
    private void requireScope(Long repositoryId, Long projectId, VisibilityService.Allowance allowance) {
        if ((repositoryId == null) == (projectId == null)) {
            throw new InvalidInputException("A rule covers exactly one repository or one project — never both, "
                    + "and never the whole estate.");
        }
        if (repositoryId != null) {
            RowVisibility.requireVisibleRepository(targets.repository(repositoryId).orElse(null), repositoryId,
                    allowance.visibility());
            return;
        }
        requireWholeProject(projectId, allowance);
    }

    private void requireWholeProject(long projectId, VisibilityService.Allowance allowance) {
        Optional<SolutionQueryService.ProjectMembers> members = projects.members(projectId);
        RowVisibility.requireEveryTargetOfProject(projectId, members.map(SolutionQueryService.ProjectMembers::name),
                members.map(SolutionQueryService.ProjectMembers::repositoryIds).orElse(List.of()),
                members.map(SolutionQueryService.ProjectMembers::targets).orElse(List.of()), allowance);
    }

    /** The targets the preview reads: the rule's repository, or the project's targets the caller sees now. */
    private List<ScanTarget> visibleTargetsOf(TriageRuleEntity rule, VisibilityService.Allowance allowance) {
        if (rule.getRepositoryId() != null) {
            ScanTarget repository = new ScanTarget.Repository(rule.getRepositoryId());
            return allowance.visibility().permits(repository) ? List.of(repository) : List.of();
        }
        Optional<SolutionQueryService.ProjectMembers> members = projects.members(rule.getProjectId());
        return members.map(found -> found.targets().stream().filter(allowance.visibility()::permits).toList())
                .orElse(List.of());
    }

    private List<IssueEntity> candidates(ScanTarget target, String type, long after) {
        String open = IssueState.OPEN.wireName();
        String review = TriageStatus.UNDER_REVIEW.wireName();
        return switch (target) {
            case ScanTarget.Repository repository -> issues.findByRepoIdAndTypeAndStateAndTriageStatusAndIdGreaterThanOrderByIdAsc(
                    repository.id(), type, open, review, after, Limit.of(MATCH_PAGE));
            case ScanTarget.Container container -> issues.findByContainerIdAndTypeAndStateAndTriageStatusAndIdGreaterThanOrderByIdAsc(
                    container.id(), type, open, review, after, Limit.of(MATCH_PAGE));
        };
    }

    // ------------------------------------------------------------------ rules of the gestures

    /** The refusal {@code VexIngestorService} gives, for the same reason: a rule settles triage, and the governor takes none. */
    private static void requireNotGovernor(Caller caller, String gesture) {
        if (Role.of(caller.user().role()).map(Role::governsPlatform).orElse(false)) {
            throw new AccessDeniedException(gesture + " settles triage decisions, and the platform governor takes "
                    + "none: it decides the rules the others act under.");
        }
    }

    /** Four-eyes as a manual triage reads it: with approval required, only a role that approves settles alone. */
    private boolean approvesAlone(Caller caller) {
        return !settings.isEnabled(Setting.FOUR_EYES_APPROVAL_REQUIRED)
                || Role.of(caller.user().role()).map(Role::canApproveTriage).orElse(false);
    }

    private static boolean isProposer(TriageRuleEntity rule, Caller caller) {
        if (rule.getProposedById() != null && rule.getProposedById().equals(caller.user().id())) {
            return true;
        }
        return rule.getProposedBy() != null && rule.getProposedBy().trim().equalsIgnoreCase(caller.user().username().trim());
    }

    private static void requireState(TriageRuleEntity rule, TriageRuleState expected, String sentence) {
        if (!expected.wireName().equals(rule.getState())) {
            throw new TriageRuleConflictException(sentence + " This one is " + rule.getState() + ".",
                    TriageRuleConflictException.STATE);
        }
    }

    private static void end(TriageRuleEntity rule, TriageRuleState state, String actor, Instant at, String reason) {
        rule.setState(state.wireName());
        rule.setEndedBy(actor);
        rule.setEndedAt(at);
        rule.setEndedReason(reason);
    }

    private static String boundedReason(String reason) {
        String why = reason == null || reason.isBlank() ? null : reason.strip();
        if (why != null && why.length() > Triage.MAX_COMMENT_LENGTH) {
            throw new InvalidInputException("The reason is longer than " + Triage.MAX_COMMENT_LENGTH + " characters.");
        }
        return why;
    }

    private static String reasonSuffix(String why) {
        return why == null ? "" : " (\"" + why + "\")";
    }

    /**
     * A gesture's write, in its own words when somebody else's gesture on the rule committed first: the rule's
     * revision refuses the second writer rather than letting it win.
     */
    private static <T> T written(Supplier<T> write) {
        try {
            return write.get();
        } catch (OptimisticLockingFailureException changed) {
            throw new TriageRuleConflictException("The rule changed while this was being recorded — somebody else "
                    + "acted on it first. Nothing was recorded: read it again.", TriageRuleConflictException.CHANGED_MEANWHILE);
        }
    }

    private static AuditLogService.Record entry(Caller caller, AuditOperation operation, TriageRuleEntity rule, String text) {
        return new AuditLogService.Record(operation, String.valueOf(rule.getId()), text, caller.user().username(),
                caller.ipAddress(), caller.userAgent());
    }

    /** What the rule says, in one line for the audit trail and the SOC. */
    static String describe(TriageRuleEntity rule) {
        String scope = rule.getRepositoryId() != null
                ? "repository " + rule.getRepositoryId()
                : "project " + rule.getProjectId();
        return "on " + scope + ", " + rule.getFindingType()
                + (rule.getIdentifier() == null ? "" : " " + rule.getIdentifier())
                + (rule.getTool() == null ? "" : " from " + rule.getTool())
                + " at " + rule.getPathGlob()
                + " -> " + rule.getStatus()
                + (rule.getJustification() == null ? "" : " (" + rule.getJustification() + ")")
                + ", review on " + rule.getExpiresAt().atZone(ZoneOffset.UTC).toLocalDate();
    }

    private static Optional<TriageRuleTerms.Match> matchOf(TriageRuleEntity rule) {
        try {
            return FindingType.fromWireName(rule.getFindingType())
                    .map(type -> new TriageRuleTerms.Match(type, rule.getIdentifier(), PathGlob.parse(rule.getPathGlob()),
                            rule.getTool()));
        } catch (InvalidInputException unreadable) {
            return Optional.empty();
        }
    }
}
