package com.asmolabs.vectispire.core.rules;

import com.asmolabs.vectispire.common.domain.audit.AuditOperation;
import com.asmolabs.vectispire.common.domain.errors.InvalidInputException;
import com.asmolabs.vectispire.common.domain.errors.NotFoundException;
import com.asmolabs.vectispire.common.domain.rules.RuleCatalogue;
import com.asmolabs.vectispire.common.domain.rules.RuleSet.TriageImpact;
import com.asmolabs.vectispire.common.domain.rules.RuleSet.UploadedFile;
import com.asmolabs.vectispire.core.audit.AuditLogService;
import com.asmolabs.vectispire.core.audit.RequestActor;
import com.asmolabs.vectispire.core.rules.persistence.SemgrepRuleSetEntity;
import java.util.List;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;
import org.springframework.stereotype.Service;

/**
 * The decisions behind the rule set routes that {@link RuleSetService} does not already make:
 * importing the upstream catalogue under an accepted licence, reading a set's impact, and
 * auditing every change to what the scanner looks for.
 *
 * <p><b>Audited, because changing the rule set is the same class of decision as changing a gate
 * policy.</b> The entries are written here, after {@link RuleSetService} has committed: its writes
 * are {@code @Transactional}, and an audit entry — its own transaction — written inside one would
 * describe a change that may still roll back. This class opens no transaction
 * of its own, which is what keeps the two apart.
 */
@Service
public class RuleSetAdministrationService {

    private final RuleSetService ruleSets;
    private final RuleCatalogueFetcher fetcher;
    private final AuditLogService audit;

    public RuleSetAdministrationService(RuleSetService ruleSets, RuleCatalogueFetcher fetcher, AuditLogService audit) {
        this.ruleSets = ruleSets;
        this.fetcher = fetcher;
        this.audit = audit;
    }

    /**
     * The listing as the route answers it.
     *
     * <p><b>Declared here rather than in the controller</b> because its element is the
     * repositories' projection, and a controller naming that type reaches the data layer by the
     * back door. The simple name is the OpenAPI schema's name, so it must not change.
     */
    public record RuleSetListing(List<RuleSetSummary> ruleSets) {}

    public RuleSetListing list() {
        return new RuleSetListing(ruleSets.list());
    }

    /** What activating this set would cost, or a 404 for a set that does not exist. */
    public TriageImpact impact(long id) {
        return ruleSets.impactOf(
                ruleSets.byId(id).orElseThrow(() -> new NotFoundException("No rule set with id " + id + ".")));
    }

    /** Stores an upload, attributed to the actor. Does not activate it. */
    public RuleSetView upload(List<UploadedFile> files, String name, RequestActor actor) {
        SemgrepRuleSetEntity stored = ruleSets.store(files == null ? List.of() : files, name, actor.username());

        audit.record(actor.entry(
                AuditOperation.RULE_SET_UPLOADED,
                String.valueOf(stored.getId()),
                "Rule set \"" + stored.getName() + "\" uploaded: " + stored.getFileCount() + " files, "
                        + stored.getRuleCount() + " rules."));
        return RuleSetView.of(stored);
    }

    /**
     * Fetches the chosen languages at the commit the caller read, and stores them. Does not
     * activate.
     *
     * <p><b>The acceptance is bound to a licence, not to a checkbox</b>: the digest the caller
     * echoes back must match the one just fetched, or "accepted" would mean "clicked a button next
     * to some text at some point".
     *
     * <p>The audit entry carries the tag, the commit and that digest, so that "which terms did we
     * agree to, and who agreed" has an answer a year from now. The languages are sorted, so the
     * same selection always reads the same in the log.
     *
     * @param filters what is left out: by default the gitleaks duplicates — they duplicate the
     *     secrets step, and their twins outlive the secret's triage — the {@code audit} rules and the
     *     low-confidence ones. The entry says, for each filter the languages reach, whether it left its
     *     rules out and how many
     */
    public RuleSetView importCatalogue(
            String commit, List<String> requestedLanguages, String licenceSha256, RuleCatalogue.Filters filters,
            RequestActor actor) {

        RuleCatalogue.requireCommit(commit);
        RuleCatalogueFetcher.Fetched fetched = fetcher.fetch();

        // **Both must still match.** The upstream is a moving branch, so between reading the
        // licence and accepting it the head can advance. Refusing is the only honest answer: an
        // acceptance that silently applied to a different commit would be worth nothing, and
        // this is the one place where "it probably did not change" is not good enough.
        if (!fetched.commit().equalsIgnoreCase(commit)) {
            throw new InvalidInputException(
                    "The upstream moved between the preview and this request: you read " + commit
                            + ", it is now " + fetched.commit() + ". Read the catalogue again.");
        }
        if (!fetched.licenceSha256().equals(licenceSha256)) {
            throw new InvalidInputException(
                    "The licence changed between the preview and this request. Read it again before accepting: "
                            + "what you agreed to is not what this commit carries.");
        }

        Set<String> languages = requestedLanguages == null ? Set.of() : Set.copyOf(requestedLanguages);
        boolean withDuplicates = filters.includeGitleaksDuplicates();
        List<UploadedFile> files = RuleCatalogue.select(fetched.contents(), languages, filters);
        boolean duplicatesReached = RuleCatalogue.reachesGitleaksDuplicates(fetched.contents(), languages);
        int auditRules = RuleCatalogue.auditRulesIn(fetched.contents(), languages);
        int lowConfidenceRules = RuleCatalogue.lowConfidenceRulesIn(fetched.contents(), languages);

        SemgrepRuleSetEntity stored = ruleSets.store(
                files,
                RuleCatalogue.nameFor(
                        fetched.commit(), languages,
                        withDuplicates && duplicatesReached,
                        filters.includeAuditRules() && auditRules > 0,
                        filters.includeLowConfidenceRules() && lowConfidenceRules > 0),
                actor.username());

        SortedSet<String> sorted = new TreeSet<>(languages);
        // **The licence digest first and the languages last.** The description is cut at 255
        // characters, and with eleven languages the digest — what the acceptance is bound to — was
        // past the cut. The languages are also in the set's name, which the entry's id leads to.
        String duplicates = !duplicatesReached ? ""
                : withDuplicates ? " gitleaks duplicates included on request."
                : " gitleaks duplicates left out.";
        String auditFilter = auditRules == 0 ? ""
                : filters.includeAuditRules() ? " " + auditRules + " audit rules included on request."
                : " " + auditRules + " audit rules left out.";
        String lowConfidence = lowConfidenceRules == 0 ? ""
                : filters.includeLowConfidenceRules() ? " " + lowConfidenceRules + " low-confidence rules included on request."
                : " " + lowConfidenceRules + " low-confidence rules left out.";
        audit.record(actor.entry(
                AuditOperation.RULE_SET_UPLOADED,
                String.valueOf(stored.getId()),
                "Fetched " + RuleCatalogue.UPSTREAM + " at commit " + fetched.commit() + ": " + stored.getRuleCount()
                        + " rules. Licence " + RuleCatalogue.LICENCE + " accepted, sha256 " + fetched.licenceSha256()
                        + "." + duplicates + auditFilter + lowConfidence + " Languages: " + String.join(", ", sorted) + "."));
        return RuleSetView.of(stored);
    }

    /** What returning to the bundled rules alone would cost: the active set's rules leave. */
    public TriageImpact deactivationImpact() {
        return ruleSets.deactivationImpact();
    }

    /**
     * Activates a set, recording the impact the operator was shown and the loss they accepted.
     *
     * @param note what the screen showed when they confirmed — what makes "why did four hundred
     *     issues close that afternoon" answerable six months later
     * @param acceptLosing the open issues the caller accepts to see resolved; the activation is
     *     refused ({@link RuleSetLosesIssuesException}) when it resolves some and this is not their
     *     number
     */
    public RuleSetView activate(long id, String note, Long acceptLosing, RequestActor actor) {
        RuleSetService.Activation activation = ruleSets.activate(id, note, acceptLosing);
        SemgrepRuleSetEntity activated = activation.activated();

        audit.record(actor.entry(
                AuditOperation.RULE_SET_ACTIVATED,
                String.valueOf(activated.getId()),
                "Rule set \"" + activated.getName() + "\" activated. " + acceptedLoss(activation.accepted()) + " "
                        + (activated.getActivationNote() == null ? "No impact recorded." : activated.getActivationNote())));
        return RuleSetView.of(activated);
    }

    /**
     * Returns to the bundled rules alone. Audited like an activation, and refused like one when the
     * active set's rules leave open issues behind.
     */
    public void deactivate(Long acceptLosing, RequestActor actor) {
        TriageImpact accepted = ruleSets.deactivateAll(acceptLosing);
        audit.record(actor.entry(
                AuditOperation.RULE_SET_DEACTIVATED,
                "all",
                "Uploaded rule sets deactivated; scans fall back to the bundled rules. " + acceptedLoss(accepted)));
    }

    /**
     * The loss the caller accepted, in the entry, written by the server from its own count — the
     * note beside it is the client's words, and a client that sent none would otherwise leave the
     * entry saying nothing of four hundred issues closing. Before the note and the rule ids after
     * the count: the description is cut at 255 characters, and the number is the part that must
     * survive the cut (the note is kept whole on the set's row).
     */
    private static String acceptedLoss(TriageImpact accepted) {
        if (accepted.affectedIssues() == 0) {
            return "No open issue resolves.";
        }
        return "Accepted loss: " + accepted.affectedIssues() + " open issue(s), " + accepted.losingIssues().size()
                + " rule(s): " + String.join(", ", accepted.losingIssues()) + ".";
    }
}
