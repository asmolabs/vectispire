package com.asmolabs.vectispire.core.issues.web;

import com.asmolabs.vectispire.core.access.VisibilityService;
import com.asmolabs.vectispire.core.access.web.security.RequiresAccount;
import com.asmolabs.vectispire.core.access.web.security.RequiresWriteAccount;
import com.asmolabs.vectispire.core.access.web.security.TrustedProxies;
import com.asmolabs.vectispire.core.access.web.security.VectispirePrincipal;
import com.asmolabs.vectispire.core.issues.TriageRuleConflictException;
import com.asmolabs.vectispire.core.issues.TriageRuleService;
import com.asmolabs.vectispire.core.issues.TriageRuleView;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Instant;
import java.util.List;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Standing triage rules (decision 0050): a triage decision written in advance for the issues a scan or an import
 * has not created yet, applied by the sync to the issues it creates and to nothing else.
 *
 * <p><b>No integration key, on any route.</b> A rule is a person's judgement, approved by another person; none of
 * these routes carries {@code @AcceptsApiKey}, so the credential confinement refuses every key here.
 *
 * <p>The routes map HTTP; the service decides — who may propose, approve, refuse, retire or revoke, whose scope a
 * caller sees, and in what words a refusal is given.
 */
@Tag(name = "Triage rules", description = "Standing triage rules: a decision approved once for the new issues it matches")
@RestController
@RequestMapping("/api/v1/triage-rules")
@RequiresAccount
public class TriageRulesController {

    private final TriageRuleService rules;
    private final VisibilityService visibility;

    public TriageRulesController(TriageRuleService rules, VisibilityService visibility) {
        this.rules = rules;
        this.visibility = visibility;
    }

    /**
     * A rule as proposed: its match, its decision and its scope.
     *
     * @param expiresAt the absolute review date, as an ISO-8601 instant
     * @param repositoryId and {@code projectId}: exactly one
     */
    public record ProposeTriageRuleRequest(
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

    /** Why a rule is refused, retired or revoked — optional, kept on the rule and in the audit trail. */
    public record EndTriageRuleRequest(String reason) {}

    private static final String NOT_FOUND = " A rule whose scope the caller does not see answers 404, \"Triage rule "
            + "not found.\", as an absent one does.";

    private static final String CONFLICT = " 409 with the type urn:vectispire:problem:" + TriageRuleConflictException.STATE
            + " when the rule is not in a state the gesture applies to, and urn:vectispire:problem:"
            + TriageRuleConflictException.CHANGED_MEANWHILE + " when another gesture on it committed first.";

    private static final String GOVERNOR = " 403 for the platform governor, which takes no triage decision.";

    @Operation(operationId = "listTriageRules", summary = "List standing triage rules", description = "The standing "
            + "triage rules whose scope the caller sees — a repository it sees, or a project the solutions tree shows "
            + "it — newest first, optionally in one state (pending_approval, active, retired, revoked, lapsed, refused; "
            + "400 for another value).")
    @GetMapping
    public List<TriageRuleView> listTriageRules(
            @AuthenticationPrincipal VectispirePrincipal principal,
            @RequestParam(required = false) String state,
            HttpServletRequest request) {
        return rules.list(state, caller(principal, request));
    }

    @Operation(operationId = "getTriageRule", summary = "Get a standing triage rule", description = "One rule." + NOT_FOUND)
    @GetMapping("/{id}")
    public TriageRuleView getTriageRule(
            @PathVariable long id, @AuthenticationPrincipal VectispirePrincipal principal, HttpServletRequest request) {
        return rules.get(id, caller(principal, request));
    }

    @Operation(operationId = "triageRuleMatches", summary = "Preview a standing triage rule's matches", description =
            "The open issues under review the rule would have matched, within what the caller sees, at most "
                    + TriageRuleService.MAX_MATCHES + " by id (truncated says there are more). A list to read: the "
                    + "rule never applies to an issue that already exists, and settling these is a person's bulk "
                    + "triage, POST /api/v1/issues/triage." + NOT_FOUND)
    @GetMapping("/{id}/matches")
    public TriageRuleService.Matches triageRuleMatches(
            @PathVariable long id, @AuthenticationPrincipal VectispirePrincipal principal, HttpServletRequest request) {
        return rules.matches(id, caller(principal, request));
    }

    @Operation(operationId = "proposeTriageRule", summary = "Propose a standing triage rule", description = "A rule "
            + "settles, the moment a scan or an import creates them, the new issues it matches: type, identifier "
            + "(exact; required for secret), path (a glob of **, * and ?; for secret it must name a directory), tool "
            + "(required for plugin and imported), with a status (not_affected with its justification, or "
            + "will_not_fix without one), a comment and an absolute review date — at most 365 days away, 90 for "
            + "secret. Its scope is exactly one repository or one project the caller sees whole (404 otherwise). "
            + "Active at once when the proposer may settle alone (four-eyes off, or a role that approves) and the "
            + "rule is not about secrets; pending_approval otherwise. 400 for anything the rule may not say." + GOVERNOR)
    @RequiresWriteAccount
    @PostMapping
    public TriageRuleView proposeTriageRule(
            @RequestBody ProposeTriageRuleRequest body,
            @AuthenticationPrincipal VectispirePrincipal principal,
            HttpServletRequest request) {
        ProposeTriageRuleRequest given = body == null
                ? new ProposeTriageRuleRequest(null, null, null, null, null, null, null, null, null, null)
                : body;
        return rules.propose(new TriageRuleService.Proposal(
                given.type(), given.identifier(), given.path(), given.tool(), given.status(), given.justification(),
                given.comment(), given.expiresAt(), given.repositoryId(), given.projectId()), caller(principal, request));
    }

    @Operation(operationId = "approveTriageRule", summary = "Approve a standing triage rule", description = "Grants a "
            + "rule waiting for approval as proposed: active from now on. Takes a role that approves triage (403 "
            + "otherwise); never the proposer (400); under four-eyes — and for a secret rule whatever the setting — "
            + "never an account the proposer administered within the approver independence window (409, "
            + "urn:vectispire:problem:approver-not-independent)." + CONFLICT + GOVERNOR + NOT_FOUND)
    @RequiresWriteAccount
    @PostMapping("/{id}/approve")
    public TriageRuleView approveTriageRule(
            @PathVariable long id, @AuthenticationPrincipal VectispirePrincipal principal, HttpServletRequest request) {
        return rules.approve(id, caller(principal, request));
    }

    @Operation(operationId = "refuseTriageRule", summary = "Refuse a standing triage rule", description = "Turns down "
            + "a rule waiting for approval — by an approver, or by its proposer withdrawing it (403 for anybody "
            + "else). It never applied to anything." + CONFLICT + GOVERNOR + NOT_FOUND)
    @RequiresWriteAccount
    @PostMapping("/{id}/refuse")
    public TriageRuleView refuseTriageRule(
            @PathVariable long id,
            @RequestBody(required = false) EndTriageRuleRequest body,
            @AuthenticationPrincipal VectispirePrincipal principal,
            HttpServletRequest request) {
        return rules.refuse(id, body == null ? null : body.reason(), caller(principal, request));
    }

    @Operation(operationId = "retireTriageRule", summary = "Retire a standing triage rule", description = "Stops an "
            + "active rule: it settles nothing new, and the issues it settled keep their decision until their own "
            + "review date." + CONFLICT + GOVERNOR + NOT_FOUND)
    @RequiresWriteAccount
    @PostMapping("/{id}/retire")
    public TriageRuleView retireTriageRule(
            @PathVariable long id,
            @RequestBody(required = false) EndTriageRuleRequest body,
            @AuthenticationPrincipal VectispirePrincipal principal,
            HttpServletRequest request) {
        return rules.retire(id, body == null ? null : body.reason(), caller(principal, request));
    }

    @Operation(operationId = "revokeTriageRule", summary = "Revoke a standing triage rule", description = "Withdraws "
            + "an active or retired rule: it settles nothing new, and every issue still carrying its decision goes "
            + "back under review now, each with a review entry naming the rule. 409 with the type "
            + "urn:vectispire:problem:issue-changed-meanwhile when a scan or a person wrote one of them meanwhile: "
            + "nothing is revoked." + CONFLICT + GOVERNOR + NOT_FOUND)
    @RequiresWriteAccount
    @PostMapping("/{id}/revoke")
    public TriageRuleView revokeTriageRule(
            @PathVariable long id,
            @RequestBody(required = false) EndTriageRuleRequest body,
            @AuthenticationPrincipal VectispirePrincipal principal,
            HttpServletRequest request) {
        return rules.revoke(id, body == null ? null : body.reason(), caller(principal, request));
    }

    /** The caller as the service judges it: its account, its allowance — the scope is the service's to refuse. */
    private TriageRuleService.Caller caller(VectispirePrincipal principal, HttpServletRequest request) {
        return new TriageRuleService.Caller(
                principal.user().orElseThrow(),
                allowanceOf(principal),
                TrustedProxies.resolvedClientAddress(request),
                request.getHeader("User-Agent"));
    }

    private VisibilityService.Allowance allowanceOf(VectispirePrincipal principal) {
        return visibility.allowance(principal.user().orElse(null), principal.credentialRestriction());
    }
}
