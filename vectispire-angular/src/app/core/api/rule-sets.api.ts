import { Injectable, inject } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { RuleCoverageAssessment, CataloguePreview, RuleSetImpact, RuleSetSummary } from '../api.models';

/**
 * The SAST rule sets: the upstream catalogue, uploads, activation, and what the active set covers.
 *
 * One stateless client per domain, named `*.api.ts` / `*Api` so that it is never mistaken for a
 * `*.service.ts` or a store holding state, and so that `scripts/check-dead-api-methods.mjs` knows
 * which files declare the API surface. No absolute URL: the development server proxies `/api`
 * (`proxy.conf.json`) and production serves both from one origin, which is what lets the CSP stay
 * on `connect-src 'self'`.
 */
@Injectable({ providedIn: 'root' })
export class RuleSetsApi {
    private readonly http = inject(HttpClient);

    /** What the upstream catalogue holds right now, and the licence text at that commit. */
    ruleCatalogue() {
        return this.http.get<CataloguePreview>('/api/v1/rule-sets/catalogue');
    }

    /**
     * Fetches the chosen languages. The digest is echoed back from the preview: it is what binds
     * the acceptance to a licence rather than to a button. The three opt-ins are always sent as
     * chosen, `false` by default, and the server leaves each class of rule out unless its flag is
     * `true`: `includeGitleaksDuplicates`, `generic/secrets/gitleaks/` and the rules of
     * `generic/secrets/security/` that gitleaks already covers; `includeAuditRules`, the rules that
     * declare `metadata.subcategory: audit`; `includeLowConfidenceRules`, those that declare
     * `metadata.confidence: LOW`. The filter is per rule, not per file, and a rule that declares
     * neither is kept.
     */
    fetchRuleCatalogue(
        commit: string,
        languages: string[],
        licenceSha256: string,
        includeGitleaksDuplicates = false,
        includeAuditRules = false,
        includeLowConfidenceRules = false
    ) {
        return this.http.post<{ id: number; ruleCount: number; fileCount: number }>('/api/v1/rule-sets/catalogue', {
            commit,
            languages,
            licence_sha256: licenceSha256,
            includeGitleaksDuplicates,
            includeAuditRules,
            includeLowConfidenceRules
        });
    }

    ruleSets() {
        return this.http.get<{ ruleSets: RuleSetSummary[] }>('/api/v1/rule-sets');
    }

    uploadRuleSet(name: string, files: { name: string; content: string }[]) {
        return this.http.post<{ id: number; contentHash: string; ruleCount: number; fileCount: number }>(
            '/api/v1/rule-sets',
            { name, files }
        );
    }

    ruleSetImpact(id: number) {
        return this.http.get<RuleSetImpact>(`/api/v1/rule-sets/${id}/impact`);
    }

    /** What returning to the bundled rules would cost: the rules the active set takes with it. */
    deactivationImpact() {
        return this.http.get<RuleSetImpact>('/api/v1/rule-sets/deactivate/impact');
    }

    /**
     * `acceptLosing` is the number of open issues the operator saw would resolve. The server
     * refuses a change that loses issues unless it equals the count it reads again when it
     * activates (409 `rule-set-activation-loses-issues`); absent when the preview lost nothing.
     */
    activateRuleSet(id: number, note: string | null, acceptLosing?: number) {
        return this.http.post<{ id: number; contentHash: string }>(`/api/v1/rule-sets/${id}/activate`, {
            note,
            ...(acceptLosing === undefined ? {} : { acceptLosing })
        });
    }

    deactivateRuleSets(acceptLosing?: number) {
        return this.http.post<{ active: null }>(
            '/api/v1/rule-sets/deactivate',
            acceptLosing === undefined ? {} : { acceptLosing }
        );
    }

    ruleCoverage(): Observable<RuleCoverageAssessment> {
        return this.http.get<RuleCoverageAssessment>('/api/v1/rule-sets/coverage');
    }
}
