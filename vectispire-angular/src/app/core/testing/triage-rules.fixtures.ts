import type { TriagedIssue, TriageRule, TriageRuleMatches } from '../api.models';
import { asSchema } from './contract';

/**
 * A standing triage rule as `GET /api/v1/triage-rules/{id}` sends it: by default a secret rule over the test
 * fixtures of repository 7, proposed by `dev.one` and waiting for a second person — the case decision 0050
 * was written for. `changes` holds what a case is about.
 */
export function triageRule(id: number, changes: Partial<TriageRule> = {}): TriageRule {
    const rule: TriageRule = {
        id,
        state: 'pending_approval',
        findingType: 'secret',
        identifier: 'generic-api-key',
        pathGlob: 'src/test/**',
        tool: null,
        repositoryId: 7,
        projectId: null,
        status: 'will_not_fix',
        justification: null,
        comment: 'Placeholders written for the tests.',
        expiresAt: '2027-02-01T00:00:00Z',
        proposedBy: 'dev.one',
        proposedAt: '2026-12-01T09:00:00Z',
        approvedBy: null,
        approvedAt: null,
        endedBy: null,
        endedAt: null,
        endedReason: null,
        ...changes
    };
    return asSchema('TriageRuleView', rule);
}

/** An open issue under review as the matches route lists it (`IssueView`). */
export function matchedIssue(id: number, changes: Partial<TriagedIssue> = {}): TriagedIssue {
    const issue: TriagedIssue = {
        id,
        type: 'secret',
        state: 'open',
        triageStatus: 'under_review',
        identifier: 'generic-api-key',
        severity: 'high',
        ticketRef: null,
        ticketUrl: null,
        isKev: false,
        timesSeen: 1,
        filePath: `src/test/resources/fixture-${id}.properties`,
        line: 3,
        firstSeenAt: '2026-11-20T08:00:00Z',
        ...changes
    };
    return asSchema('IssueView', issue);
}

export function ruleMatches(ruleId: number, issues: TriagedIssue[], truncated = false): TriageRuleMatches {
    return asSchema('Matches', { ruleId, issues, truncated });
}
