package com.asmolabs.vectispire.common.domain.issues;

import com.asmolabs.vectispire.common.domain.errors.InvalidInputException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Objects;
import java.util.stream.Collectors;

/**
 * What a standing triage rule says — its match and its decision — and the rules a proposal is held to
 * (decision 0050 §2 and §5).
 *
 * <p>In the domain, with no database, for the reason {@link Triage} is: these are vocabulary rules and date
 * arithmetic, and the narrowness a {@code secret} rule is held to has to be testable exhaustively. A service
 * applies the result to a row.
 *
 * <p><b>A rule is never edited.</b> Changing a match, a scope or a decision is retiring the rule and proposing
 * another, so a history entry naming rule 42 always means what rule 42 said. Nothing here offers a change.
 */
public final class TriageRuleTerms {

    private TriageRuleTerms() {}

    /** A rule's review date is at most a year away: a class of findings is judged again at least yearly. */
    public static final int MAX_REVIEW_DAYS = 365;

    /** And at most a quarter for a {@code secret} rule (§5): a credential that slipped through comes back to someone. */
    public static final int MAX_SECRET_REVIEW_DAYS = 90;

    /** The issue's identifier column. A rule names the scanner's value exactly, and none longer is stored. */
    public static final int MAX_IDENTIFIER_LENGTH = 255;

    /** The issue's tool column. */
    public static final int MAX_TOOL_LENGTH = 200;

    /**
     * What a person asks for, as the request spells it: wire names, and nothing judged yet.
     *
     * @param type one finding type, by wire name
     * @param identifier the scanner's rule id, exactly — required for a {@code secret} rule, optional otherwise
     * @param path a glob over the repository-relative path ({@link PathGlob})
     * @param tool the tool key ({@code plugin:<id>}, {@code import:<source>/<tool>}) — required for a
     *     tool-scoped type, as the fingerprint requires it, and refused for any other
     * @param status {@code not_affected} or {@code will_not_fix}
     * @param justification the VEX justification: required with {@code not_affected}, refused with
     *     {@code will_not_fix} (decision 0041 §1)
     * @param comment why the class of findings is harmless — required
     * @param expiresAt the absolute review date — required
     */
    public record Proposal(
            String type,
            String identifier,
            String path,
            String tool,
            String status,
            String justification,
            String comment,
            Instant expiresAt) {}

    /**
     * Which findings a rule decides.
     *
     * @param identifier null when the rule covers every identifier of its type (never for a secret)
     * @param tool null unless the type is tool-scoped
     */
    public record Match(FindingType type, String identifier, PathGlob path, String tool) {

        public Match {
            Objects.requireNonNull(type, "type");
            Objects.requireNonNull(path, "path");
        }

        /**
         * Whether a finding is covered — read on the scanner's own values, the ones its fingerprint is computed
         * from, before anything clips them for a column.
         */
        public boolean matches(Candidate finding) {
            if (!type.wireName().equals(finding.type())) {
                return false;
            }
            if (identifier != null && !identifier.equals(finding.identifier())) {
                return false;
            }
            if (tool != null && !tool.equals(finding.tool())) {
                return false;
            }
            return path.matches(finding.path());
        }
    }

    /** A finding as a rule reads it: its type's wire name, its identifier, its path and its tool key, whole. */
    public record Candidate(String type, String identifier, String path, String tool) {}

    /** What a rule decides: the fields {@link Triage#decide} validates, with an absolute review date. */
    public record Decision(TriageStatus status, VexJustification justification, String comment, Instant expiresAt) {}

    /** A proposal that passed: what the rule will say for as long as it exists. */
    public record Terms(Match match, Decision decision) {

        /**
         * Whether the rule takes two people whatever {@code triage_four_eyes_required} says (§5): a secret rule
         * settles leaks nobody has seen, and nothing on the control plane can tell a placeholder from a live
         * credential.
         */
        public boolean alwaysTakesTwoPeople() {
            return match.type() == FindingType.SECRET;
        }
    }

    /**
     * Validates a proposal.
     *
     * @param asOf the moment of the proposal, from which the review date is bounded
     * @throws InvalidInputException on anything a rule may not say, in a sentence meant to be shown as it stands
     */
    public static Terms validate(Proposal proposal, Instant asOf) {
        FindingType type = FindingType.fromWireName(blankToNull(proposal.type()))
                .orElseThrow(() -> new InvalidInputException("A rule names one finding type: "
                        + Arrays.stream(FindingType.values()).map(FindingType::wireName).collect(Collectors.joining(", "))
                        + "."));
        boolean secret = type == FindingType.SECRET;

        String identifier = blankToNull(proposal.identifier());
        if (identifier != null && identifier.length() > MAX_IDENTIFIER_LENGTH) {
            throw new InvalidInputException("The identifier is longer than " + MAX_IDENTIFIER_LENGTH + " characters.");
        }
        if (secret && identifier == null) {
            // §5.1: one gitleaks rule, never all of them. A private-key or a cloud-provider rule matching under a
            // test directory is still a person's decision.
            throw new InvalidInputException("A secret rule names one scanner rule exactly (generic-api-key, jwt…): "
                    + "a rule over every kind of secret is refused.");
        }

        String tool = blankToNull(proposal.tool());
        if (type.toolScoped() && tool == null) {
            throw new InvalidInputException("A " + type.wireName() + " rule names the tool key its findings carry "
                    + "(plugin:<id> or import:<source>/<tool>): the same rule id means another check in another tool.");
        }
        if (!type.toolScoped() && tool != null) {
            throw new InvalidInputException("A tool key narrows only a plugin's or an imported finding; a "
                    + type.wireName() + " finding carries none, and the rule would match nothing.");
        }
        if (tool != null && tool.length() > MAX_TOOL_LENGTH) {
            throw new InvalidInputException("The tool key is longer than " + MAX_TOOL_LENGTH + " characters.");
        }

        PathGlob path = PathGlob.parse(proposal.path());
        if (secret && !path.namesADirectory()) {
            // §5.2: `**`, `*`, `**/*.json` would settle every leak of the repository; a directory is the class.
            throw new InvalidInputException("A secret rule names a directory in its path (src/test/**, "
                    + "**/fixtures/**): a pattern without one would settle every leak of the scope.");
        }

        Decision decision = decide(proposal, secret, asOf);
        return new Terms(new Match(type, identifier, path, tool), decision);
    }

    private static Decision decide(Proposal proposal, boolean secret, Instant asOf) {
        String statusName = blankToNull(proposal.status());
        TriageStatus status = TriageStatus.fromWireName(statusName).orElse(null);
        if (status == TriageStatus.FIXED) {
            throw new InvalidInputException(
                    "A rule cannot declare fixed: it cannot know that a finding not yet seen has been repaired.");
        }
        if (status != TriageStatus.NOT_AFFECTED && status != TriageStatus.WILL_NOT_FIX) {
            // A rule that only marks `affected` saves nobody a decision, and `pending_approval` is the rule's own
            // state, not a decision it repeats.
            throw new InvalidInputException("A rule settles what it matches: not_affected or will_not_fix.");
        }

        String justificationName = blankToNull(proposal.justification());
        VexJustification justification = null;
        if (justificationName != null) {
            justification = VexJustification.fromWireName(justificationName)
                    .orElseThrow(() -> new InvalidInputException("Unknown VEX justification: "
                            + Arrays.stream(VexJustification.values()).map(VexJustification::wireName)
                                    .collect(Collectors.joining(", ")) + "."));
        }
        // The same two sentences `Triage.decide` refuses with, for the same reasons: an exported not_affected
        // without its justification is an invalid VEX statement, and an accepted risk is no argument that the
        // product is not affected (decision 0041).
        if (status == TriageStatus.NOT_AFFECTED && justification == null) {
            throw new InvalidInputException("A justification is required for this triage status (VEX requirement).");
        }
        if (status == TriageStatus.WILL_NOT_FIX && justification != null) {
            throw new InvalidInputException("A risk accepted carries no VEX justification: it is not an argument that "
                    + "the product is not affected.");
        }

        String comment = blankToNull(proposal.comment());
        if (comment == null) {
            throw new InvalidInputException("A rule says why the class of findings it settles is harmless: the "
                    + "comment is required.");
        }
        if (comment.length() > Triage.MAX_COMMENT_LENGTH) {
            throw new InvalidInputException("The comment is longer than " + Triage.MAX_COMMENT_LENGTH + " characters.");
        }

        Instant expiresAt = proposal.expiresAt();
        if (expiresAt == null) {
            throw new InvalidInputException("A rule carries a review date: it is judged again then, and its issues "
                    + "come back under review.");
        }
        if (!expiresAt.isAfter(asOf)) {
            throw new InvalidInputException("The review date is in the future.");
        }
        int maxDays = secret ? MAX_SECRET_REVIEW_DAYS : MAX_REVIEW_DAYS;
        if (expiresAt.isAfter(asOf.atZone(ZoneOffset.UTC).plusDays(maxDays).toInstant())) {
            throw new InvalidInputException(secret
                    ? "A secret rule is reviewed at most " + MAX_SECRET_REVIEW_DAYS + " days from today."
                    : "A rule is reviewed at most " + MAX_REVIEW_DAYS + " days from today.");
        }
        return new Decision(status, justification, comment, expiresAt);
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.strip();
    }
}
