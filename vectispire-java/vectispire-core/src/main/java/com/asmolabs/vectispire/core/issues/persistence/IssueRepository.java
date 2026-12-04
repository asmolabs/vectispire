package com.asmolabs.vectispire.core.issues.persistence;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import org.springframework.data.domain.Limit;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

public interface IssueRepository
        extends JpaRepository<IssueEntity, Long>, JpaSpecificationExecutor<IssueEntity>, IssueAggregateQueries {

    /**
     * The issues whose target is among {@code :repoIds} and {@code :containerIds}, the target being the
     * row's repository when it names one and its image otherwise — {@code IssueEntity.target()}, which
     * {@code Visibility.permits} is asked of, the rule the scan history applies, and the one {@code
     * IssueSpecifications.visible} writes for the backlog.
     *
     * <p><b>Not {@code repoId in :repoIds or containerId in :containerIds}</b>, which the exceptions
     * register read with until 0.11.1. The issue sync writes one column, from its scan's target, but its
     * first version copied both of the scan's and the schema forbids neither; such an issue matched
     * through the image a reader was granted while it belongs to a repository they were not: the second
     * lock in the service dropped it from the page, but the cursor is taken from the rows read and named
     * that exception's instant and id. One spelling, so the first page and the next cannot drift apart.
     */
    String WITHIN = "(i.repoId in :repoIds or (i.repoId is null and i.containerId in :containerIds))";

    /**
     * The rows a specification selects, as a projection — only the columns {@code shape} names are
     * read. Spring Data's fluent query, kept here so that a service hands over a specification and a
     * record and never holds the query API itself ({@code ArchitectureTest.servicesHoldNoQueryApi}).
     */
    default <R> List<R> findAllAs(Specification<IssueEntity> specification, Class<R> shape) {
        return findBy(specification, query -> query.as(shape).all());
    }

    /**
     * The issues that currently carry an exception, newest decision first.
     *
     * <p><b>Driven by the issue's state rather than by the decision log, and the difference is a
     * defect.</b> The register used to read triage <em>events</em>: an issue granted, expired and
     * granted again produced two rows and was counted twice, and one whose exception had since
     * been withdrawn kept its old row for ever — a register of current exceptions listing
     * exceptions that no longer exist, which is the one thing it must never do.
     *
     * <p>No visibility clause: this one and {@link #findWithExceptionAfter} serve a reader who sees
     * everything. A restricted reader is read through {@link #findWithExceptionWithin} and {@link
     * #findWithExceptionAfterWithin}, which carry one — the cursor is taken from the last row read.
     */
    @Query("""
            select i from IssueEntity i
             where i.triageStatus in :statuses
             order by i.triagedAt desc, i.id desc""")
    List<IssueEntity> findWithException(
            @Param("statuses") Collection<String> statuses, Limit limit);

    /**
     * The page of exceptions after a cursor.
     *
     * <p><b>A second method rather than a nullable parameter</b>, for the reason spelt out on
     * {@code GateVerdictRepository.pageAfter}: an untyped null in a comparison runs on MySQL and fails on
     * PostgreSQL, and that has already shipped here once.
     *
     * <p>{@code triagedAt} can be null on a row written before triage recorded one. Such a row
     * sorts last under {@code desc} on every engine here, so it is reachable only on the final
     * page — where the cursor never points, because a final page is short.
     */
    @Query("""
            select i from IssueEntity i
             where i.triageStatus in :statuses
               and (i.triagedAt < :triagedAt or (i.triagedAt = :triagedAt and i.id < :id))
             order by i.triagedAt desc, i.id desc""")
    List<IssueEntity> findWithExceptionAfter(
            @Param("statuses") Collection<String> statuses,
            @Param("triagedAt") Instant triagedAt,
            @Param("id") Long id,
            Limit limit);

    /**
     * {@link #findWithException}, within the targets a restricted reader may see.
     *
     * <p><b>The visibility clause the two above do not carry, and why the register needs it</b> — the
     * gate verdict register's defect (8200ff43), here too. Read unfiltered, a page's cursor named the last
     * row read, its instant and its id, whether or not the reader could see it: a reader restricted to one
     * repository paging with a limit of one walked every risk acceptance of the estate — how many, when,
     * and their issue ids — page by empty page. Filtered here, every row read is one the reader may see,
     * and so is every cursor. Neither list is ever empty: the caller passes an id no row has instead.
     */
    @Query("""
            select i from IssueEntity i
             where i.triageStatus in :statuses
               and\s""" + WITHIN + """
             order by i.triagedAt desc, i.id desc""")
    List<IssueEntity> findWithExceptionWithin(
            @Param("statuses") Collection<String> statuses,
            @Param("repoIds") Collection<Long> repoIds,
            @Param("containerIds") Collection<Long> containerIds,
            Limit limit);

    /** {@link #findWithExceptionAfter}, within the targets a restricted reader may see; see {@link #findWithExceptionWithin}. */
    @Query("""
            select i from IssueEntity i
             where i.triageStatus in :statuses
               and\s""" + WITHIN + """
               and (i.triagedAt < :triagedAt or (i.triagedAt = :triagedAt and i.id < :id))
             order by i.triagedAt desc, i.id desc""")
    List<IssueEntity> findWithExceptionAfterWithin(
            @Param("statuses") Collection<String> statuses,
            @Param("repoIds") Collection<Long> repoIds,
            @Param("containerIds") Collection<Long> containerIds,
            @Param("triagedAt") Instant triagedAt,
            @Param("id") Long id,
            Limit limit);

    List<IssueEntity> findByFingerprintIn(java.util.Collection<String> fingerprints);

    List<IssueEntity> findByIdentifier(String identifier);

    /**
     * The open, unsettled issues of one severity whose remediation deadline passed in {@code [since,
     * before)} — first seen in that window, read against the severity's window — and that the SOC
     * has not been told about, in identifier order from {@code afterId}.
     *
     * <p>{@code not in} the settled statuses, for the reason {@code IssueSpecifications} gives: a
     * status this version does not know still counts as undecided. The lower bound is what keeps the
     * backlog already late at the upgrade — or after a window is shortened — from being announced in
     * one burst; the marker is what keeps a breach from being announced twice.
     */
    @Query("""
            select i from IssueEntity i
             where i.state = :state and i.severity = :severity
               and i.firstSeenAt < :before and i.firstSeenAt >= :since
               and i.slaBreachSignalledAt is null
               and i.triageStatus not in :settled
               and i.id > :afterId
             order by i.id""")
    List<IssueEntity> findUnsignalledBreaches(
            @Param("state") String state,
            @Param("severity") String severity,
            @Param("before") Instant before,
            @Param("since") Instant since,
            @Param("settled") Collection<String> settled,
            @Param("afterId") long afterId,
            Limit limit);

    /**
     * The open issues of one target, restricted to the types a scan actually looked at.
     *
     * <p>The type filter is the whole safety of the resolution pass: without it a scan that
     * only looked for secrets would resolve the target's vulnerabilities as well.
     */
    @Query("""
            select i from IssueEntity i
             where i.state = :state and i.type in :types
               and ((:repoId is not null and i.repoId = :repoId)
                    or (:containerId is not null and i.containerId = :containerId))""")
    List<IssueEntity> findOpenByTarget(
            @Param("state") String state,
            @Param("types") java.util.Collection<String> types,
            @Param("repoId") Long repoId,
            @Param("containerId") Long containerId);

    /**
     * A target's open issues of the given tools — what a clean run of a plugin, or an import of one
     * tool's report, may resolve. Never by type alone: one plugin reporting nothing says nothing
     * about another plugin's findings on the same target.
     */
    @Query("""
            select i from IssueEntity i
             where i.state = :state and i.type in :types and i.tool in :tools
               and ((:repoId is not null and i.repoId = :repoId)
                    or (:containerId is not null and i.containerId = :containerId))""")
    List<IssueEntity> findOpenByTargetAndTools(
            @Param("state") String state,
            @Param("types") java.util.Collection<String> types,
            @Param("tools") java.util.Collection<String> tools,
            @Param("repoId") Long repoId,
            @Param("containerId") Long containerId);

    /**
     * Every open issue counted once, grouped by target and by the three axes the compliance
     * summary reports on.
     *
     * <p><b>One query for a page of targets, not nine per target.</b> The summary asked for four
     * severities, the KEV flag and three finding types, per target, inside its loop — nine round
     * trips per row, so a hundred-target estate produced nine hundred for one page. That is the
     * shape {@code TriageEventRepository.findForIssues} was written to avoid, and it is invisible to a
     * test for the same reason: a demo database answers all nine before anyone notices.
     *
     * <p><b>Visibility is not applied here, deliberately, and that is safe because it is purely
     * target-scoped.</b> {@code IssueFilters} restricts by {@code repoId}/{@code containerId} and
     * nothing else, so grouping by target and reading only the groups whose target the caller can
     * already see gives exactly the same numbers. The caller is responsible for that last step —
     * which it does by iterating the visibility-filtered target list rather than this result.
     *
     * @return rows of {@code [repoId, containerId, severity, type, isKev, count]}
     */
    @Query("""
            select i.repoId, i.containerId, i.severity, i.type, i.isKev, count(i.id)
              from IssueEntity i
             where i.state = :state and i.triageStatus not in :settled
             group by i.repoId, i.containerId, i.severity, i.type, i.isKev""")
    List<Object[]> countOpenGroupedByTarget(@Param("state") String state, @Param("settled") Collection<String> settled);

    /**
     * Open issues of one type, counted by the identifier that produced them.
     *
     * <p>Read from the issue alone: it carries its own type and identifier, and that
     * identifier <em>is</em> the analyser's rule id. Joining the findings to reach it would
     * add a join for a column already here, and would count an issue once per scan that saw
     * it.
     */

    @Query("""
            select i.identifier, count(i.id) from IssueEntity i
             where i.state = :state and i.type = :type and i.identifier is not null
             group by i.identifier""")
    List<Object[]> countOpenByIdentifier(@Param("state") String state, @Param("type") String type);

    /**
     * Open, not dismissed, and with no ticket yet.
     *
     * <p>{@code not_affected} and {@code fixed} are excluded: those are the two judgments that
     * say "nothing to plan". Everything else — including {@code under_review}, which is the
     * default — stays a candidate, because an issue nobody has looked at yet is exactly the one
     * that needs to exist somewhere other than a dashboard.
     *
     * <p><b>Most severe first</b>, not oldest first: the per-pass ceiling has to serve what
     * matters most. A mature backlog ordered by identifier would spend its twenty tickets on
     * harmless findings inserted a year ago, and yesterday's critical would wait days for its
     * turn.
     */
    @Query("""
            select i from IssueEntity i
             where i.state = :state and i.ticketRef is null and i.triageStatus not in :excluded
             order by case i.severity
                        when 'critical' then 0 when 'high' then 1 when 'medium' then 2
                        when 'low' then 3 when 'negligible' then 4 else 5 end asc,
                      i.id asc""")
    List<IssueEntity> findActionableWithoutTicket(
            @Param("state") String state, @Param("excluded") Collection<String> excluded, Limit limit);

    /**
     * Every issue carrying a tracker's reference, as stored or behind the {@code #} GitLab and GitHub
     * references are kept with — oldest first.
     *
     * <p><b>A list, not an optional.</b> A reference is not unique: a person may attach one ticket to
     * several findings — one CVE across forty repositories is one ticket — and {@code 12} and {@code #12}
     * both match. As an {@code Optional}, two rows were an {@code IncorrectResultSizeDataAccessException}:
     * the anonymous webhook answered 500 for that ticket, at every delivery.
     */
    @Query("select i from IssueEntity i where i.ticketRef = :ref or i.ticketRef = concat('#', :ref) order by i.id")
    List<IssueEntity> findByTicketRefOrIid(@Param("ref") String ref);

    /**
     * Resolved findings whose ticket Vectispire opened and has not yet closed.
     *
     * <p>Only those it opened: a reference a person attached names a ticket somebody else may own,
     * and closing it with the integration's token was a way to have Vectispire close any ticket in
     * the project by attaching it to a finding one could resolve.
     */
    @Query("""
            select i from IssueEntity i
             where i.state = 'resolved' and i.ticketRef is not null and not i.ticketRef like 'CLOSED:%'
               and i.ticketAttachedBy is null""")
    List<IssueEntity> findResolvedWithOpenTicket(Limit limit);

    /**
     * Records the ticket a sweep opened — <b>only on an issue that carries none</b>, so 0 when one was
     * attached meanwhile.
     *
     * <p>Set once and never cleared: it is what stops a ticket rising from the dead on every
     * rescan, and it is the sweep's deduplication key. The sweep reads its candidates, then calls the
     * tracker, for seconds: a reference a person attached in between was overwritten by the one the
     * sweep had just opened, and the person's ticket lost its link. The condition keeps theirs; the
     * caller says what became of the ticket it opened.
     */
    @Transactional
    @Modifying(clearAutomatically = true)
    @Query("""
            update IssueEntity i set i.ticketRef = :reference, i.ticketUrl = :url, i.revision = i.revision + 1,
                   i.ticketClaimedBy = null, i.ticketClaimUntil = null
             where i.id = :id and i.ticketRef is null""")
    int attachTicket(@Param("id") Long id, @Param("reference") String reference, @Param("url") String url);

    /**
     * Claims the issue for {@code holder}'s ticket sweep until {@code until}: 1 when it is now {@code holder}'s —
     * no reference, and no claim still running at {@code at}, **its own included**: two passes in one process are two
     * askers too (the database test runs exactly that, and caught the first version letting a holder reclaim). The
     * row count names the winner, as the leader's lease does. Not a revision: nothing a person edits has changed.
     */
    @Transactional
    @Modifying(clearAutomatically = true)
    @Query("""
            update IssueEntity i set i.ticketClaimedBy = :holder, i.ticketClaimUntil = :until
             where i.id = :id and i.ticketRef is null
               and (i.ticketClaimUntil is null or i.ticketClaimUntil <= :at)""")
    int claimTicket(@Param("id") Long id, @Param("holder") String holder, @Param("until") Instant until,
            @Param("at") Instant at);

    /** Gives {@code holder}'s claim up — the tracker refused, or a person attached a reference meanwhile. */
    @Transactional
    @Modifying(clearAutomatically = true)
    @Query("""
            update IssueEntity i set i.ticketClaimedBy = null, i.ticketClaimUntil = null
             where i.id = :id and i.ticketClaimedBy = :holder""")
    int releaseTicketClaim(@Param("id") Long id, @Param("holder") String holder);

    /**
     * Marks the ticket a sweep closed — {@code CLOSED:} before its reference — while the issue still carries
     * that reference; 0 when a person replaced it meanwhile, whose ticket this does not describe.
     */
    @Transactional
    @Modifying(clearAutomatically = true)
    @Query("""
            update IssueEntity i set i.ticketRef = concat('CLOSED:', :reference), i.revision = i.revision + 1
             where i.id = :id and i.ticketRef = :reference""")
    int markTicketClosed(@Param("id") Long id, @Param("reference") String reference);

    /** Records a reference a person attached, and who: Vectispire will not close that ticket. */
    @Transactional
    @Modifying(clearAutomatically = true)
    @Query("""
            update IssueEntity i set i.ticketRef = :reference, i.ticketUrl = :url, i.ticketAttachedBy = :by,
                   i.revision = i.revision + 1
             where i.id = :id""")
    int attachTicketBy(
            @Param("id") Long id,
            @Param("reference") String reference,
            @Param("url") String url,
            @Param("by") String by);

    /**
     * The issues whose review date has passed.
     *
     * <p>Selected on the date alone, and the caller re-checks the status: the rule that decides
     * what counts as expired lives in the domain, and duplicating it here would be two answers
     * to one question, disagreeing the day either changes.
     */
    @Query("select i from IssueEntity i where i.triageExpiresAt is not null and i.triageExpiresAt <= :asOf")
    List<IssueEntity> findWithExpiredTriage(@Param("asOf") Instant asOf);

    /**
     * The issues carrying a standing triage rule's decision, by id after a cursor — what a revocation sends back
     * under review, a page at a time: a rule over a busy repository may carry thousands.
     */
    List<IssueEntity> findByTriageRuleIdAndIdGreaterThanOrderByIdAsc(Long triageRuleId, Long afterId, Limit limit);

    /**
     * A repository's issues of one type in one state and triage, by id after a cursor — the candidates a rule's
     * preview reads its glob over. The identifier, the tool and the path are matched by the rule itself, which is
     * the only place the glob is understood.
     */
    List<IssueEntity> findByRepoIdAndTypeAndStateAndTriageStatusAndIdGreaterThanOrderByIdAsc(
            Long repoId, String type, String state, String triageStatus, Long afterId, Limit limit);

    /** The same for a container image's issues. */
    List<IssueEntity> findByContainerIdAndTypeAndStateAndTriageStatusAndIdGreaterThanOrderByIdAsc(
            Long containerId, String type, String state, String triageStatus, Long afterId, Limit limit);

    /** How many issues carry each of these rules' decision now; a rule carried by none has no row. */
    @Query("""
            select i.triageRuleId as ruleId, count(i) as issues from IssueEntity i
             where i.triageRuleId in :ruleIds
             group by i.triageRuleId""")
    List<RuleIssueCount> countByTriageRules(@Param("ruleIds") Collection<Long> ruleIds);

    /**
     * One repository's issues in a given state, in full.
     *
     * <p>Ordered so a report built from them reads the same twice: severity has no natural SQL
     * order, so the identifier decides, and a digest that reshuffles on every run would make two
     * reports differ for no reason anybody could point at.
     */
    @Query("""
            select i from IssueEntity i
             where i.repoId = :repoId and i.state = :state
             order by i.type asc, i.identifier asc, i.id asc""")
    List<IssueEntity> findByRepositoryAndState(@Param("repoId") Long repoId, @Param("state") String state);

    /**
     * One repository's issues in a state whose triage is not settled, in whatever narrow shape the
     * caller declares.
     *
     * <p>The attack graph reads thirteen columns off each issue and none of the rest; it was
     * materialising a managed row per issue to do it. <b>And it drew settled issues</b>: a CVE
     * argued {@code not_affected} became a node on an exploitation path, the one screen whose whole
     * claim is "this can be reached". {@code not in} the settled statuses rather than {@code in}
     * the others, so a status this version does not know still counts — see {@code IssueFilters}.
     */
    @Query("""
            select i from IssueEntity i
             where i.repoId = :repoId and i.state = :state and i.triageStatus not in :settled
             order by i.type asc, i.identifier asc, i.id asc""")
    <T> List<T> findUnsettledByRepositoryAndState(
            @Param("repoId") Long repoId,
            @Param("state") String state,
            @Param("settled") Collection<String> settled,
            Class<T> shape);

    /** One repository's open issues, for a page that shows one target rather than all of them. */
    @Query("""
            select count(i.id) from IssueEntity i
             where i.state = :state and i.repoId = :repoId""")
    long countByStateAndRepository(@Param("state") String state, @Param("repoId") Long repoId);

    /** Open issues per repository, for the target list's badge. */
    @Query("""
            select new com.asmolabs.vectispire.core.issues.persistence.OpenIssueCount(i.repoId, count(i.id))
              from IssueEntity i
             where i.state = :state and i.repoId is not null
             group by i.repoId""")
    List<OpenIssueCount> countOpenByRepository(@Param("state") String state);

    @Query("""
            select new com.asmolabs.vectispire.core.issues.persistence.OpenIssueCount(i.containerId, count(i.id))
              from IssueEntity i
             where i.state = :state and i.containerId is not null
             group by i.containerId""")
    List<OpenIssueCount> countOpenByContainer(@Param("state") String state);

    /**
     * A page of the issues in none of {@code states} that name an identifier, after {@code afterId}
     * in id order — keyset, so each page costs the same however deep the walk is — read in {@code
     * shape}, a record whose components are the entity's property names.
     */
    <R> List<R> findByIdGreaterThanAndStateNotInAndIdentifierIsNotNullOrderByIdAsc(
            long afterId, Collection<String> states, Limit limit, Class<R> shape);

    /** Sets the exploited-in-the-wild flag on these issues, and nothing else of their rows. */
    @Transactional
    @Modifying
    @Query("update IssueEntity i set i.isKev = :kev where i.id in :ids")
    int setKev(@Param("ids") Collection<Long> ids, @Param("kev") boolean kev);

    /** Sets one EPSS score on these issues, and nothing else of their rows. */
    @Transactional
    @Modifying
    @Query("update IssueEntity i set i.epssScore = :score where i.id in :ids")
    int setEpssScore(@Param("ids") Collection<Long> ids, @Param("score") Double score);

    /**
     * Every issue in one state. <b>The whole estate</b> — for the security overview, which shows
     * every target, and for nothing that wants one.
     */
    List<IssueEntity> findByState(String state);

    /**
     * The same rows, in whatever narrow shape the caller declares.
     *
     * <p>For the readers that want a handful of columns from every issue in the deployment. The
     * entity form above loads one managed object per row, which the estate-wide overview paid on
     * every dashboard open — see {@code IssueRows}.
     */
    <T> List<T> findByState(String state, Class<T> shape);

    /**
     * One target's issues in one state.
     *
     * <p><b>Why two methods rather than one taking both ids.</b> A single query would need
     * {@code (:repoId is null or …)}, and a null parameter compared to a column is the shape
     * PostgreSQL refuses to type — <i>could not determine data type of parameter</i> — which is
     * one of the divergences the engine campaign exists to catch. Two derived queries carry their
     * types on their signatures.
     *
     * <p>The container form also requires {@code repoId} to be null, so that a row carrying both
     * ids is attributed exactly as {@code targetOf} attributes it: to the repository, and to the
     * repository only.
     */
    List<IssueEntity> findByStateAndRepoId(String state, Long repoId);

    /**
     * The same, less the settled triage, in whatever narrow shape the caller declares — the attack
     * path overview's read, which must agree with {@link #findUnsettledByRepositoryAndState}: the
     * overview and the single graph were two code paths giving one answer until only one of them
     * dropped dismissed issues.
     */
    <T> List<T> findByStateAndRepoIdInAndTriageStatusNotIn(
            String state, java.util.Collection<Long> repoIds, java.util.Collection<String> settled, Class<T> shape);

    List<IssueEntity> findByStateAndRepoIdIsNullAndContainerId(String state, Long containerId);

    /**
     * The heaviest rules, files or targets of one issue type.
     *
     * <p>Three queries rather than one parameterized by a column name: a column name that
     * arrives as a string is a column name that can arrive from a request, and "the grouping
     * axis is injectable" is how a filter becomes an injection point.
     */
    @Query("""
            select i.identifier, count(i.id) as total from IssueEntity i
             where i.state = :state and i.type = :type
             group by i.identifier
             order by total desc""")
    List<Object[]> countOpenByRule(@Param("state") String state, @Param("type") String type, Limit limit);

    @Query("""
            select i.filePath, count(i.id) as total from IssueEntity i
             where i.state = :state and i.type = :type
             group by i.filePath
             order by total desc""")
    List<Object[]> countOpenByFile(@Param("state") String state, @Param("type") String type, Limit limit);

    @Query("""
            select i.repoId, count(i.id) as total from IssueEntity i
             where i.state = :state and i.type = :type and i.repoId is not null
             group by i.repoId
             order by total desc""")
    List<Object[]> countOpenByTargetRepository(@Param("state") String state, @Param("type") String type, Limit limit);

    /**
     * These repositories' issues of one built-in type, counted per repository, severity and state, the
     * settled triage left out — by {@code not in}, so that a triage status this version does not know
     * is counted (decision 0032 §6). Every state is counted, the reader deciding which is resolved.
     *
     * <p>{@code repoIds} binds one parameter per element: the caller hands at most a thousand.
     */
    @Query("""
            select i.repoId, i.severity, i.state, count(i.id) from IssueEntity i
             where i.repoId in :repoIds and i.type = :type and i.triageStatus not in :settled
             group by i.repoId, i.severity, i.state""")
    List<Object[]> countUnsettledOfTypeWithin(
            @Param("repoIds") Collection<Long> repoIds, @Param("type") String type,
            @Param("settled") Collection<String> settled);

    /**
     * The same, for one tool's issues — {@code plugin:<id>} or {@code import:<source>/<tool>}, the
     * fingerprint's own tool key — never a type, which would count every plugin's issues as one's.
     */
    @Query("""
            select i.repoId, i.severity, i.state, count(i.id) from IssueEntity i
             where i.repoId in :repoIds and i.tool = :tool and i.triageStatus not in :settled
             group by i.repoId, i.severity, i.state""")
    List<Object[]> countUnsettledOfToolWithin(
            @Param("repoIds") Collection<Long> repoIds, @Param("tool") String tool,
            @Param("settled") Collection<String> settled);

    long countByStateAndType(String state, String type);

    /**
     * How many distinct rules — or files — the backlog of one type touches.
     *
     * <p>Counted rather than taken from the length of the top-N list, which is what the NestJS
     * screen did: it always answered "8" once there were eight or more, so the figure meant
     * "the list below is full" and read as "the debt comes from eight rules".
     */
    @Query("""
            select count(distinct i.identifier) from IssueEntity i
             where i.state = :state and i.type = :type and i.identifier is not null""")
    long countDistinctRules(@Param("state") String state, @Param("type") String type);

    @Query("""
            select count(distinct i.filePath) from IssueEntity i
              where i.state = :state and i.type = :type and i.filePath is not null""")
    long countDistinctFiles(@Param("state") String state, @Param("type") String type);

    @Query("select i.id from IssueEntity i where i.containerId = :containerId")
    List<Long> findIdsByContainerId(@Param("containerId") Long containerId);

    @Query("select i.id from IssueEntity i where i.repoId = :repoId")
    List<Long> findIdsByRepoId(@Param("repoId") Long repoId);

    @Query("""
            select i.id from IssueEntity i
             where (i.containerId is not null and i.containerId not in (select c.id from ContainerEntity c))
                or (i.repoId is not null and i.repoId not in (select r.id from RepositoryEntity r))""")
    List<Long> findOrphanedIds();

    /**
     * Deletes in one statement, <b>after flushing what the persistence context still holds</b>.
     *
     * <p>The purge before it removes the triage events, ticket links and findings through Spring Data's derived deletes, which load
     * each row and queue its removal until the next flush. Executed straight away, this statement
     * took the parents first, the schema's cascade took the children with them, and the queued
     * removals then found nothing at commit: an optimistic-locking failure, and a target that could
     * not be deleted once anybody had triaged one of its findings. Found by {@code
     * TargetDeletionTest} on 2026-09-26; the deletion service had carried it since it was written.
     *
     * <p>{@code @Transactional} was missing too, against the rule in {@code package-info}: its one
     * caller always held a transaction, which is exactly how the omission survives review.
     */
    @Transactional
    @Modifying(flushAutomatically = true)
    @Query("delete from IssueEntity i where i.id in :ids")
    void deleteByIdIn(@Param("ids") Collection<Long> ids);
}
