import { provideHttpClient, withXhr } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ActivatedRoute, convertToParamMap, provideRouter, Router } from '@angular/router';
import { of } from 'rxjs';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { TriageRule } from '@/app/core/api.models';
import { SessionStore } from '@/app/core/session.store';
import { useEnglish } from '@/app/core/testing/english';
import { sessionUser } from '@/app/core/testing/session.fixtures';
import { SOLUTION_TREE } from '@/app/core/testing/solutions.fixtures';
import { repositorySummary } from '@/app/core/testing/targets.fixtures';
import { triageRule } from '@/app/core/testing/triage-rules.fixtures';
import { TriageRules } from './triage-rules';

/**
 * The list of standing rules. The state filter lives in the URL, so a link meaning "waiting for approval" asks
 * the server for those and shows the control set; and proposing is offered only to an account that may write.
 */
describe('the standing triage rules', () => {
    let fixture: ComponentFixture<TriageRules>;
    let http: HttpTestingController;
    const dom = () => fixture.nativeElement as HTMLElement;

    beforeEach(() => TestBed.resetTestingModule());

    async function open(
        role: string,
        query: Record<string, string>,
        rules: TriageRule[],
        sent: string | null = query['state'] ?? null
    ): Promise<void> {
        TestBed.configureTestingModule({
            imports: [TriageRules],
            providers: [
                provideHttpClient(withXhr()),
                provideHttpClientTesting(),
                provideRouter([]),
                {
                    provide: ActivatedRoute,
                    useValue: {
                        snapshot: { queryParamMap: convertToParamMap(query) },
                        queryParamMap: of(convertToParamMap(query))
                    }
                }
            ]
        });
        TestBed.inject(SessionStore).open('token', sessionUser(role));
        useEnglish();
        http = TestBed.inject(HttpTestingController);
        fixture = TestBed.createComponent(TriageRules);
        fixture.detectChanges();
        http.expectOne('/api/v1/repositories').flush([repositorySummary(7, { displayName: 'payments-api' })]);
        http.expectOne('/api/v1/solutions').flush(SOLUTION_TREE);
        const list = http.expectOne((call) => call.url === '/api/v1/triage-rules');
        expect(list.request.params.get('state')).toBe(sent);
        list.flush(rules);
        fixture.detectChanges();
        await fixture.whenStable();
        fixture.detectChanges();
    }

    it('lists each rule with its state, its match, its scope by name and its decision', async () => {
        await open('USER', {}, [
            triageRule(12),
            triageRule(9, {
                state: 'active',
                findingType: 'sast',
                identifier: null,
                pathGlob: '**/generated/**',
                repositoryId: null,
                projectId: 12,
                status: 'not_affected',
                justification: 'vulnerable_code_not_in_execute_path'
            })
        ]);

        const rows = Array.from(dom().querySelectorAll('[data-testid="triage-rules"] tbody tr'));
        expect(rows).toHaveLength(2);
        const first = rows[0].textContent?.replace(/\s+/g, ' ') ?? '';
        expect(first).toContain('Rule #12');
        expect(first).toContain('Waiting for approval');
        expect(first).toContain('generic-api-key');
        expect(first).toContain('Repository payments-api');
        expect(first).toContain('dev.one');
        const second = rows[1].textContent?.replace(/\s+/g, ' ') ?? '';
        expect(second).toContain('Active');
        expect(second).toContain('Project Payments / Ledger');
        expect(second).toContain('Vulnerable code not in the execute path');
        expect(rows[1].querySelector('a')?.getAttribute('href')).toBe('/triage-rules/9');
    });

    it('asks for the state the link carries and shows it in the control', async () => {
        await open('USER', { state: 'pending_approval' }, [triageRule(12)]);

        expect(fixture.componentInstance.state()).toBe('pending_approval');
        expect(dom().querySelector('p-select')?.textContent).toContain('Waiting for approval');
    });

    it('drops a state it does not know rather than sending it', async () => {
        await open('USER', { state: 'archived' }, [], null);

        expect(fixture.componentInstance.state()).toBeNull();
        expect(dom().textContent).toContain('No standing rule.');
    });

    it('writes a chosen state into the URL', async () => {
        await open('USER', {}, []);
        const navigate = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);

        fixture.componentInstance.state.set('active');
        fixture.componentInstance.stateChanged();

        expect(navigate).toHaveBeenCalledWith([], expect.objectContaining({ queryParams: { state: 'active' } }));
    });

    it('offers a new rule to an account that may write, and not to an auditor or the governor', async () => {
        await open('USER', {}, []);
        expect(dom().querySelector('[data-testid="triage-rule-new"]')?.getAttribute('href')).toBe('/triage-rules/new');

        for (const role of ['AUDITOR', 'SUPERUSER']) {
            TestBed.resetTestingModule();
            await open(role, {}, []);
            expect(dom().querySelector('[data-testid="triage-rule-new"]'), role).toBeNull();
        }
    });

    it('shows the server’s refusal', () => {
        TestBed.configureTestingModule({
            imports: [TriageRules],
            providers: [provideHttpClient(withXhr()), provideHttpClientTesting(), provideRouter([])]
        });
        useEnglish();
        http = TestBed.inject(HttpTestingController);
        fixture = TestBed.createComponent(TriageRules);
        fixture.detectChanges();
        const refusal = { title: 'Bad Request', status: 400, detail: 'Unknown rule state: x.' };
        http.expectOne((call) => call.url === '/api/v1/triage-rules').flush(refusal, {
            status: 400,
            statusText: 'Bad Request'
        });
        fixture.detectChanges();

        expect(dom().textContent).toContain('Unknown rule state: x.');
    });
});
