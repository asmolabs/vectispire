import { provideHttpClient, withXhr } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { beforeEach, describe, expect, it } from 'vitest';
import type { TriageRule, TriageRuleMatches } from '@/app/core/api.models';
import { SessionStore } from '@/app/core/session.store';
import { useEnglish, useFrench } from '@/app/core/testing/english';
import { sessionUser } from '@/app/core/testing/session.fixtures';
import { SOLUTION_TREE } from '@/app/core/testing/solutions.fixtures';
import { repositorySummary } from '@/app/core/testing/targets.fixtures';
import { matchedIssue, ruleMatches, triageRule } from '@/app/core/testing/triage-rules.fixtures';
import { TriageRuleDetail } from './triage-rule-detail';

/**
 * One standing rule's page (decision 0050), read through the DOM: which gestures a reader is offered is only
 * visible there, and a gesture shown to the wrong account is a button the server answers with 403.
 */
describe('a standing triage rule', () => {
    let fixture: ComponentFixture<TriageRuleDetail>;
    let http: HttpTestingController;
    const dom = () => fixture.nativeElement as HTMLElement;
    const text = () => dom().textContent?.replace(/\s+/g, ' ') ?? '';
    const button = (testId: string) => dom().querySelector<HTMLButtonElement>(`[data-testid="${testId}"] button`);

    beforeEach(() => {
        TestBed.resetTestingModule();
        TestBed.configureTestingModule({
            imports: [TriageRuleDetail],
            providers: [provideHttpClient(withXhr()), provideHttpClientTesting(), provideRouter([])]
        });
        http = TestBed.inject(HttpTestingController);
    });

    async function open(
        role: string,
        username: string,
        rule: TriageRule,
        matches: TriageRuleMatches = ruleMatches(rule.id, [])
    ): Promise<void> {
        TestBed.inject(SessionStore).open('token', sessionUser(role, { username }));
        useEnglish();
        fixture = TestBed.createComponent(TriageRuleDetail);
        fixture.componentRef.setInput('id', String(rule.id));
        fixture.detectChanges();
        // The rule is asked for on a microtask, once the route's input is bound.
        await Promise.resolve();
        http.expectOne('/api/v1/repositories').flush([repositorySummary(7, { displayName: 'payments-api' })]);
        http.expectOne('/api/v1/solutions').flush(SOLUTION_TREE);
        http.expectOne(`/api/v1/triage-rules/${rule.id}`).flush(rule);
        http.expectOne(`/api/v1/triage-rules/${rule.id}/matches`).flush(matches);
        fixture.detectChanges();
    }

    it('shows its terms, its scope by name, and who proposed it', async () => {
        await open('CISO', 'sec.lead', triageRule(12));

        expect(text()).toContain('Rule #12');
        expect(text()).toContain('Waiting for approval');
        expect(text()).toContain('Repository payments-api');
        expect(dom().querySelector('[data-testid="triage-rule-identifier"]')?.textContent?.trim()).toBe(
            'generic-api-key'
        );
        expect(text()).toContain('src/test/**');
        expect(dom().querySelector('[data-testid="triage-rule-proposed"]')?.textContent).toContain('dev.one');
        expect(dom().querySelector('[data-testid="triage-rule-approved"]')?.textContent).toContain('not approved');
    });

    it('offers an approver who is not the proposer to approve or refuse a waiting rule, and nothing else', async () => {
        await open('CISO', 'sec.lead', triageRule(12));

        expect(button('triage-rule-approve')).not.toBeNull();
        expect(button('triage-rule-refuse')?.textContent?.trim()).toBe('Refuse');
        expect(button('triage-rule-retire')).toBeNull();
        expect(button('triage-rule-revoke')).toBeNull();
    });

    it('approves, and shows the rule the server answers as active', async () => {
        await open('CISO', 'sec.lead', triageRule(12));

        button('triage-rule-approve')!.click();
        const call = http.expectOne('/api/v1/triage-rules/12/approve');
        expect(call.request.method).toBe('POST');
        call.flush(triageRule(12, { state: 'active', approvedBy: 'sec.lead', approvedAt: '2026-12-04T10:00:00Z' }));
        http.expectOne('/api/v1/triage-rules/12/matches').flush(ruleMatches(12, []));
        fixture.detectChanges();

        expect(dom().querySelector('[data-testid="triage-rule-state"]')?.textContent).toContain('Active');
        expect(dom().querySelector('[data-testid="triage-rule-approved"]')?.textContent).toContain('sec.lead');
        // Active now: the waiting gestures are gone, the ending ones are offered.
        expect(button('triage-rule-approve')).toBeNull();
        expect(button('triage-rule-retire')).not.toBeNull();
    });

    it('shows the server’s refusal of an approval — an approver the proposer administered, say', async () => {
        await open('CISO', 'sec.lead', triageRule(12));

        button('triage-rule-approve')!.click();
        // RFC 7807, as the server answers it; the sentence is in `detail`.
        const refusal = {
            type: 'urn:vectispire:problem:approver-not-independent',
            title: 'Conflict',
            status: 409,
            detail: 'sec.lead administered dev.one’s account within the independence window.'
        };
        http.expectOne('/api/v1/triage-rules/12/approve').flush(refusal, { status: 409, statusText: 'Conflict' });
        fixture.detectChanges();

        expect(text()).toContain('sec.lead administered dev.one’s account within the independence window.');
        expect(dom().querySelector('[data-testid="triage-rule-state"]')?.textContent).toContain('Waiting for approval');
    });

    it('never offers the proposer an approval, even one whose role approves', async () => {
        await open('CISO', 'dev.one', triageRule(12, { findingType: 'sast', identifier: null, pathGlob: '**' }));

        expect(button('triage-rule-approve')).toBeNull();
        expect(button('triage-rule-refuse')?.textContent?.trim()).toBe('Refuse');
    });

    it('lets a proposer who cannot approve withdraw their own rule, with a reason', async () => {
        await open('USER', 'Dev.One ', triageRule(12));

        expect(button('triage-rule-approve')).toBeNull();
        expect(button('triage-rule-refuse')?.textContent?.trim()).toBe('Withdraw');

        button('triage-rule-refuse')!.click();
        fixture.detectChanges();
        expect(document.querySelector('[data-testid="triage-rule-consequence"]')?.textContent).toContain(
            'never applies to anything'
        );
        fixture.componentInstance.reason.set('  Wrong directory.  ');
        fixture.componentInstance.confirm();
        const call = http.expectOne('/api/v1/triage-rules/12/refuse');
        expect(call.request.body).toEqual({ reason: 'Wrong directory.' });
    });

    it('offers another ordinary account nothing on a waiting rule', async () => {
        await open('USER', 'someone.else', triageRule(12));

        expect(dom().querySelector('[data-testid="triage-rule-gestures"]')).toBeNull();
    });

    it('offers an auditor nothing at all, whatever the state', async () => {
        await open('AUDITOR', 'auditor', triageRule(12, { state: 'active' }));

        expect(dom().querySelector('[data-testid="triage-rule-gestures"]')).toBeNull();
    });

    it('says before the click that revoking sends its issues back to review, and that retiring does not', async () => {
        await open('USER', 'someone.else', triageRule(12, { state: 'active', approvedBy: 'sec.lead' }));

        button('triage-rule-revoke')!.click();
        fixture.detectChanges();
        const consequence = () => document.querySelector('[data-testid="triage-rule-consequence"]')?.textContent ?? '';
        expect(consequence()).toContain('every issue it settled goes back under review now');

        fixture.componentInstance.close();
        fixture.detectChanges();
        button('triage-rule-retire')!.click();
        fixture.detectChanges();
        expect(consequence()).toContain('stay decided until their review date');
        expect(consequence()).not.toContain('back under review');
    });

    it('revokes with no reason as a body with none, and reads the matches again', async () => {
        await open('USER', 'someone.else', triageRule(12, { state: 'retired' }));

        expect(button('triage-rule-retire')).toBeNull();
        button('triage-rule-revoke')!.click();
        fixture.detectChanges();
        fixture.componentInstance.confirm();
        const call = http.expectOne('/api/v1/triage-rules/12/revoke');
        expect(call.request.body).toStrictEqual({});
        call.flush(triageRule(12, { state: 'revoked', endedBy: 'someone.else', endedAt: '2026-12-04T11:00:00Z' }));
        http.expectOne('/api/v1/triage-rules/12/matches').flush(ruleMatches(12, [matchedIssue(40)]));
        fixture.detectChanges();

        expect(fixture.componentInstance.gesture()).toBeNull();
        expect(dom().querySelector('[data-testid="triage-rule-ended"]')?.textContent).toContain('someone.else');
        expect(dom().querySelector('[data-testid="triage-rule-gestures"]')).toBeNull();
    });

    it('sends one request however often the reason form is submitted', async () => {
        await open('USER', 'someone.else', triageRule(12, { state: 'active' }));

        button('triage-rule-retire')!.click();
        fixture.detectChanges();
        const form = document.querySelector('#triage-rule-reason')!.closest('form')!;
        form.dispatchEvent(new Event('submit'));
        form.dispatchEvent(new Event('submit'));
        expect(http.match('/api/v1/triage-rules/12/retire').length).toBe(1);
    });

    it('lists the existing issues it would match, and links to the backlog narrowed alike', async () => {
        await open('CISO', 'sec.lead', triageRule(12, { state: 'active' }), ruleMatches(12, [matchedIssue(40)]));

        const matches = dom().querySelector('[data-testid="triage-rule-matches"]')!;
        expect(matches.textContent).toContain('1 issue matches.');
        expect(matches.querySelector('a[href="/issues/40"]')).not.toBeNull();

        const link = new URL(
            dom().querySelector<HTMLAnchorElement>('[data-testid="triage-rule-backlog"]')!.href,
            'http://x'
        );
        expect(link.pathname).toBe('/issues');
        expect(Object.fromEntries(link.searchParams)).toEqual({
            state: 'open',
            triage_status: 'under_review',
            type: 'secret',
            identifier: 'generic-api-key',
            repository_id: '7'
        });
        // The backlog cannot narrow by path, so the reader is told it may list more.
        expect(matches.textContent).toContain('cannot narrow by path');
    });

    it('carries the project for a project rule, and says nothing of a wider list when the rule has no path', async () => {
        await open(
            'CISO',
            'sec.lead',
            triageRule(12, { state: 'active', findingType: 'sast', repositoryId: null, projectId: 12, pathGlob: '**' }),
            ruleMatches(12, [matchedIssue(41, { type: 'sast' })])
        );

        const link = new URL(
            dom().querySelector<HTMLAnchorElement>('[data-testid="triage-rule-backlog"]')!.href,
            'http://x'
        );
        expect(link.searchParams.get('project_id')).toBe('12');
        expect(link.searchParams.has('repository_id')).toBe(false);
        expect(text()).not.toContain('cannot narrow by path');
        expect(text()).toContain('Project Payments / Ledger');
    });

    it('says when the preview stops at its bound', async () => {
        await open(
            'CISO',
            'sec.lead',
            triageRule(12, { state: 'active' }),
            ruleMatches(12, [matchedIssue(40), matchedIssue(41)], true)
        );

        expect(text()).toContain('More issues match than are listed: the first 2 are shown.');
    });

    it('reads in French', async () => {
        await open('CISO', 'sec.lead', triageRule(12));
        useFrench();
        fixture.detectChanges();

        expect(text()).toContain('Règle n° 12');
        expect(text()).toContain('En attente d’approbation');
        expect(text()).toContain('Dépôt payments-api');
    });
});
