import { Injectable, inject } from '@angular/core';
import { HttpClient, HttpParams } from '@angular/common/http';
import { Observable } from 'rxjs';
import type { TriageRule, TriageRuleMatches, TriageRuleProposal } from '../api.models';

/**
 * Standing triage rules (decision 0050): a settling decision written in advance for the issues a scan
 * creates later.
 *
 * Every route answers 404 for a rule whose scope the caller does not see, as for one that does not
 * exist, and the writes refuse the platform governor. Three gestures take an optional reason; the
 * server keeps it as the rule's `endedReason`.
 */
@Injectable({ providedIn: 'root' })
export class TriageRulesApi {
    private readonly http = inject(HttpClient);

    /** Newest first; `state` narrows to one of the six, nothing lists them all. */
    list(state?: string | null): Observable<TriageRule[]> {
        let params = new HttpParams();
        if (state) params = params.set('state', state);
        return this.http.get<TriageRule[]>('/api/v1/triage-rules', { params });
    }

    rule(id: number): Observable<TriageRule> {
        return this.http.get<TriageRule>(`/api/v1/triage-rules/${id}`);
    }

    /**
     * The open issues under review the rule would have matched. A list to read: the rule never applies to
     * an issue that already exists — settling these is a person's bulk triage, under their own name.
     */
    matches(id: number): Observable<TriageRuleMatches> {
        return this.http.get<TriageRuleMatches>(`/api/v1/triage-rules/${id}/matches`);
    }

    propose(proposal: TriageRuleProposal): Observable<TriageRule> {
        return this.http.post<TriageRule>('/api/v1/triage-rules', proposal);
    }

    approve(id: number): Observable<TriageRule> {
        return this.http.post<TriageRule>(`/api/v1/triage-rules/${id}/approve`, {});
    }

    /** A waiting rule turned down by an approver, or withdrawn by its proposer. */
    refuse(id: number, reason: string | null): Observable<TriageRule> {
        return this.http.post<TriageRule>(`/api/v1/triage-rules/${id}/refuse`, endRequest(reason));
    }

    /** Stops an active rule; the issues it settled keep their decision until their review date. */
    retire(id: number, reason: string | null): Observable<TriageRule> {
        return this.http.post<TriageRule>(`/api/v1/triage-rules/${id}/retire`, endRequest(reason));
    }

    /** Withdraws an active or retired rule; every issue still carrying its decision goes back under review. */
    revoke(id: number, reason: string | null): Observable<TriageRule> {
        return this.http.post<TriageRule>(`/api/v1/triage-rules/${id}/revoke`, endRequest(reason));
    }
}

/** No key at all when there is no reason: the server reads an absent reason as "none given". */
function endRequest(reason: string | null): { reason?: string } {
    const trimmed = reason?.trim();
    return trimmed ? { reason: trimmed } : {};
}
