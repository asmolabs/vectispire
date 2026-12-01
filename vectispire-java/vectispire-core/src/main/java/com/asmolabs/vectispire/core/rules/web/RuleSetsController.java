package com.asmolabs.vectispire.core.rules.web;

import com.asmolabs.vectispire.common.domain.rules.RuleCatalogue;
import com.asmolabs.vectispire.common.domain.rules.RuleCoverage;
import com.asmolabs.vectispire.common.domain.rules.RuleSet.TriageImpact;
import com.asmolabs.vectispire.common.domain.rules.RuleSet.UploadedFile;
import com.asmolabs.vectispire.core.access.web.security.RequestActors;
import com.asmolabs.vectispire.core.access.web.security.RequiresGovernanceRead;
import com.asmolabs.vectispire.core.access.web.security.RequiresSecurityLead;
import com.asmolabs.vectispire.core.access.web.security.VectispirePrincipal;
import com.asmolabs.vectispire.core.rules.RuleCatalogueFetcher;
import com.asmolabs.vectispire.core.rules.RuleCoverageService;
import com.asmolabs.vectispire.core.rules.RuleSetAdministrationService;
import com.asmolabs.vectispire.core.rules.RuleSetAdministrationService.RuleSetListing;
import com.asmolabs.vectispire.core.rules.RuleSetLosesIssuesException;
import com.asmolabs.vectispire.core.rules.RuleSetView;
import com.fasterxml.jackson.annotation.JsonProperty;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import java.util.Map;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Uploading Semgrep rule sets, and choosing which one is active.
 *
 * <p><b>Administrators only, and audited.</b> Changing the rule set changes what the scanner
 * looks for, which is the same class of decision as changing a gate policy.
 *
 * <p><b>Upload and activation are two calls, deliberately.</b> Activation is the destructive
 * one: a rule that is not in the new set stops being found, and the next scan resolves its open
 * issues along with their triage. The impact route exists so the screen can say how many, by
 * name, before anybody clicks — and the activation is refused unless it carries that number back
 * ({@code acceptLosing}), which the audit entry records.
 */
@RestController
@RequestMapping("/api/v1/rule-sets")
@RequiresGovernanceRead
public class RuleSetsController {

    private final RuleSetAdministrationService administration;
    private final RuleCatalogueFetcher fetcher;

    private final RuleCoverageService coverageService;

    public RuleSetsController(
            RuleSetAdministrationService administration, RuleCatalogueFetcher fetcher,
            RuleCoverageService coverageService) {
        this.administration = administration;
        this.fetcher = fetcher;
        this.coverageService = coverageService;
    }

    public record UploadRequest(String name, List<UploadedFile> files) {}

    public record Uploaded(Long id, String contentHash, int ruleCount, int fileCount) {}

    /**
     * @param note what the operator was shown when they confirmed
     * @param acceptLosing the number of open issues the caller accepts to see resolved — the impact's
     *     {@code affectedIssues}, or the refusal's; needed only when the activation resolves some
     */
    public record ActivateRequest(String note, Long acceptLosing) {}

    /** @param acceptLosing as on an activation: needed only when the active set's rules hold open issues */
    public record DeactivateRequest(Long acceptLosing) {}

    private static final String LOSS_RULE = " A change that would resolve open issues at the next scan — their "
            + "rules leave the active set — answers 409 with the type urn:vectispire:problem:"
            + RuleSetLosesIssuesException.CAUSE + ", its affectedIssues and losingIssues members read at the "
            + "refusal, unless acceptLosing equals affectedIssues: a lower, higher or stale number is refused with "
            + "the current one. A change that resolves nothing needs no acceptLosing.";

    /**
     * @param languages how many rule files each holds, so a choice is made on a number rather
     *     than on a name
     * @param categories how many rule files declare each OWASP category. <b>Answers before the
     *     import a question that could only be asked after it.</b> The grid marks a category "not
     *     covered" when no installed rule declares it; knowing what this catalogue holds says
     *     whether that is a limit of the product or an import nobody made
     * @param licence the text at this tag, shown in full. Not summarised: a summary of a licence
     *     is an opinion about a licence
     * @param licenceSha256 echoed back on acceptance, which is what binds the two together
     * @param gitleaksDuplicates how many of the rule files counted under {@code generic} duplicate
     *     the secrets step — the upstream's ports of gitleaks' rules ({@code generic/secrets/gitleaks/})
     *     and the files of {@code generic/secrets/security/} a default rule of gitleaks already covers —
     *     which an import leaves out unless {@code includeGitleaksDuplicates} asks for them
     * @param auditRules by language, how many <b>rules</b> (not files) declare {@code
     *     metadata.subcategory: audit} — a construct to review, not a confirmed flaw — which an import
     *     leaves out unless {@code includeAuditRules} asks for them. The gitleaks duplicates are not counted
     * @param lowConfidenceRules by language, how many rules declare {@code metadata.confidence: LOW}, left
     *     out unless {@code includeLowConfidenceRules} asks for them. A rule both audit and low counts in both
     */
    public record CataloguePreview(
            String upstream,
            String commit,
            String licenceName,
            String licence,
            @JsonProperty("licence_sha256") String licenceSha256,
            Map<String, Integer> languages,
            Map<String, Integer> categories,
            int gitleaksDuplicates,
            Map<String, Integer> auditRules,
            Map<String, Integer> lowConfidenceRules) {}

    /**
     * @param includeGitleaksDuplicates {@code true} to import {@code generic/secrets/gitleaks/} and the
     *     files of {@code generic/secrets/security/} a default rule of gitleaks covers as well.
     *     Absent or {@code false} leaves those rules out: they look for what the secrets step already
     *     looks for, and each finding would come back as a SAST twin of the secret that stays open
     *     once the secret is triaged
     * @param includeAuditRules {@code true} to keep the rules whose {@code metadata.subcategory} names
     *     {@code audit}. Absent or {@code false} leaves them out, rule by rule: a file keeps its other rules
     * @param includeLowConfidenceRules {@code true} to keep the rules whose {@code metadata.confidence} is
     *     {@code LOW}. Absent or {@code false} leaves them out. A rule that declares no confidence is kept
     */
    public record CatalogueRequest(
            String commit,
            List<String> languages,
            @JsonProperty("licence_sha256") String licenceSha256,
            Boolean includeGitleaksDuplicates,
            Boolean includeAuditRules,
            Boolean includeLowConfidenceRules) {}

    @GetMapping
    public RuleSetListing list() {
        return administration.list();
    }

    /**
     * Stores an upload. Does not activate it.
     *
     * <p>The files arrive as JSON rather than multipart, which is not only simpler: there is no
     * archive to extract server-side, and therefore no path traversal to guard against. The
     * names are recorded and never used as paths.
     */
    @RequiresSecurityLead
    @PostMapping
    public Uploaded upload(
            @RequestBody UploadRequest body,
            @AuthenticationPrincipal VectispirePrincipal principal,
            HttpServletRequest request) {

        RuleSetView stored =
                administration.upload(body.files(), body.name(), RequestActors.of(principal, request));
        return new Uploaded(
                stored.id(), stored.contentHash(), stored.ruleCount(), stored.fileCount());
    }

    /**
     * What this instance can actually see, for the banner the screens raise.
     *
     * <p><b>A fresh deployment scans one pattern in one language and finds nothing</b>, which
     * every other screen renders exactly like code that is clean. This route is what lets them
     * say otherwise — and it names the ecosystems that are uncovered rather than the setting that
     * is unset, because an operator acts on the first and not the second.
     *
     * <p>Open to any account: it describes this instance's own configuration, names no target and
     * discloses no finding. A reader who cannot see a repository can still be told that the
     * deployment does not analyse Go.
     */
    @Operation(summary = "Rule coverage", description = "Whether the installed rules reach the ecosystems in the estate.")
    @ApiResponse(responseCode = "200", description = "Coverage assessed")
    @GetMapping("/coverage")
    public RuleCoverage.Assessment coverage() {
        return coverageService.assess();
    }

    /**
     * What the upstream catalogue holds at a tag, and under what terms.
     *
     * <p><b>Fetched, not summarised from memory.</b> The licence is read from the checkout,
     * because it can change between commits and a stored copy would let somebody accept a text
     * that is not the one they are about to receive.
     *
     * <p>Answering takes a clone, so it is reserved to the role that can act on the answer — the
     * import below is a security lead's — and it is kept ten minutes rather than refetched on each
     * request. The acceptance stays meaningful because the import clones again and checks the
     * licence digest; the preview is only what the screen shows before that.
     */
    @RequiresSecurityLead
    @GetMapping("/catalogue")
    public CataloguePreview catalogue() {
        RuleCatalogueFetcher.Preview preview = fetcher.preview();
        return new CataloguePreview(
                RuleCatalogue.UPSTREAM,
                preview.commit(),
                RuleCatalogue.LICENCE,
                preview.licence(),
                preview.licenceSha256(),
                preview.languages(),
                preview.categories(),
                preview.gitleaksDuplicates(),
                preview.auditRules(),
                preview.lowConfidenceRules());
    }

    /**
     * Fetches the chosen languages and stores them as a rule set. Does not activate it.
     *
     * <p><b>The acceptance is bound to a licence, not to a checkbox.</b> The digest the caller
     * echoes back must match the one just fetched: without that, "accepted" would mean "clicked
     * a button next to some text at some point", and the text could have changed in between.
     *
     * <p>The audit entry carries the tag, the commit and that digest. A year from now, "which
     * terms did we agree to, and who agreed" has an answer.
     *
     * <p><b>What it does not do is activate.</b> The set lands beside an uploaded one and goes
     * through the same impact preview, because a fetched set can destroy triage exactly as an
     * uploaded one can — more so, since it is larger.
     */
    @RequiresSecurityLead
    @PostMapping("/catalogue")
    public Uploaded fetchCatalogue(
            @RequestBody CatalogueRequest body,
            @AuthenticationPrincipal VectispirePrincipal principal,
            HttpServletRequest request) {

        RuleSetView stored = administration.importCatalogue(
                body.commit(), body.languages(), body.licenceSha256(),
                new RuleCatalogue.Filters(
                        Boolean.TRUE.equals(body.includeGitleaksDuplicates()),
                        Boolean.TRUE.equals(body.includeAuditRules()),
                        Boolean.TRUE.equals(body.includeLowConfidenceRules())),
                RequestActors.of(principal, request));
        return new Uploaded(
                stored.id(), stored.contentHash(), stored.ruleCount(), stored.fileCount());
    }

    /**
     * What activating this set would cost.
     *
     * <p><b>The screen must show this before offering the button.</b> A rule id enters an issue's
     * fingerprint, so the rules that disappear take their open issues with them — the triage
     * decisions, the justifications, the review dates. Nothing errors, and the dashboard looks
     * better afterwards, which is precisely why it has to be said out loud.
     */
    @GetMapping("/{id}/impact")
    public TriageImpact impact(@PathVariable long id) {
        return administration.impact(id);
    }

    /**
     * Activates a set.
     *
     * <p>{@code note} is what the operator was shown when they confirmed. Recording it is what
     * makes "why did four hundred issues close that afternoon" answerable six months later.
     * {@code acceptLosing} is what makes the loss a decision: without it an activation that
     * resolves open issues is refused, and the refusal says how many.
     */
    @Operation(summary = "Activate rule set", description = "Makes this set the active one, beside the bundled "
            + "rules." + LOSS_RULE)
    // Declaring the 409 drops the 200 springdoc would infer, so it is declared too, as it was inferred.
    @ApiResponse(responseCode = "200", description = "OK",
            content = @Content(mediaType = "*/*", schema = @Schema(type = "object",
                    additionalProperties = Schema.AdditionalPropertiesValue.TRUE)))
    @ApiResponse(responseCode = "409", description = "The activation would resolve open issues and acceptLosing "
            + "is not their number",
            content = @Content(mediaType = "application/problem+json",
                    schema = @Schema(implementation = RuleSetRefusals.LosesIssues.class)))
    @RequiresSecurityLead
    @PostMapping("/{id}/activate")
    public Map<String, Object> activate(
            @PathVariable long id,
            @RequestBody(required = false) ActivateRequest body,
            @AuthenticationPrincipal VectispirePrincipal principal,
            HttpServletRequest request) {

        String note = body == null || body.note() == null || body.note().isBlank() ? null : body.note().trim();
        Long acceptLosing = body == null ? null : body.acceptLosing();
        RuleSetView activated = administration.activate(id, note, acceptLosing, RequestActors.of(principal, request));
        return Map.of("id", activated.id(), "contentHash", activated.contentHash());
    }

    /** What returning to the bundled rules alone would cost, as {@link #impact} says it for a set. */
    @GetMapping("/deactivate/impact")
    public TriageImpact deactivationImpact() {
        return administration.deactivationImpact();
    }

    /** Returns to the bundled rules alone. Audited like an activation: it changes coverage. */
    @Operation(summary = "Deactivate rule sets", description = "Returns to the bundled rules alone." + LOSS_RULE)
    @ApiResponse(responseCode = "200", description = "OK",
            content = @Content(mediaType = "*/*", schema = @Schema(type = "object",
                    additionalProperties = Schema.AdditionalPropertiesValue.TRUE)))
    @ApiResponse(responseCode = "409", description = "Returning to the bundled rules would resolve open issues and "
            + "acceptLosing is not their number",
            content = @Content(mediaType = "application/problem+json",
                    schema = @Schema(implementation = RuleSetRefusals.LosesIssues.class)))
    @RequiresSecurityLead
    @PostMapping("/deactivate")
    public Map<String, Object> deactivate(
            @RequestBody(required = false) DeactivateRequest body,
            @AuthenticationPrincipal VectispirePrincipal principal, HttpServletRequest request) {

        administration.deactivate(body == null ? null : body.acceptLosing(), RequestActors.of(principal, request));
        return java.util.Collections.singletonMap("active", null);
    }
}
