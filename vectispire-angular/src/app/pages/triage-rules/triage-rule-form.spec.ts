import { provideHttpClient, withXhr } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { ActivatedRoute, convertToParamMap, provideRouter, Router } from '@angular/router';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { TriageRuleProposal } from '@/app/core/api.models';
import { SessionStore } from '@/app/core/session.store';
import { useEnglish } from '@/app/core/testing/english';
import { sessionUser } from '@/app/core/testing/session.fixtures';
import { SOLUTION_TREE } from '@/app/core/testing/solutions.fixtures';
import { repositorySummary } from '@/app/core/testing/targets.fixtures';
import { triageRule } from '@/app/core/testing/triage-rules.fixtures';
import { namesADirectory, TriageRuleForm } from './triage-rule-form';

/** `yyyy-MM-dd`, `days` from today in local time, as the date input writes it. */
function day(days: number): string {
    const now = new Date();
    const at = new Date(now.getFullYear(), now.getMonth(), now.getDate() + days);
    return `${at.getFullYear()}-${String(at.getMonth() + 1).padStart(2, '0')}-${String(at.getDate()).padStart(2, '0')}`;
}

describe('namesADirectory, as PathGlob reads it', () => {
    it.each([
        ['src/test/**', true],
        ['**/fixtures/*.json', true],
        ['src/**', true],
        ['**', false],
        ['*', false],
        ['**/*.json', false],
        ['**/config.json', false],
        ['test*/**', false]
    ])('%s → %s', (glob, expected) => {
        expect(namesADirectory(glob)).toBe(expected);
    });
});

/**
 * Proposing a rule. The backlog hands its filters over in the URL, so the prefilling is tested through the
 * route; the secret rule's narrowness (decision 0050 §5) is checked before the click, and the server's own
 * refusal is shown as it says it.
 */
describe('the standing rule form', () => {
    let fixture: ComponentFixture<TriageRuleForm>;
    let http: HttpTestingController;
    const dom = () => fixture.nativeElement as HTMLElement;
    const form = () => fixture.componentInstance;

    beforeEach(() => TestBed.resetTestingModule());

    function open(query: Record<string, string> = {}, role = 'USER'): void {
        TestBed.configureTestingModule({
            imports: [TriageRuleForm],
            providers: [
                provideHttpClient(withXhr()),
                provideHttpClientTesting(),
                provideRouter([]),
                { provide: ActivatedRoute, useValue: { snapshot: { queryParamMap: convertToParamMap(query) } } }
            ]
        });
        TestBed.inject(SessionStore).open('token', sessionUser(role));
        useEnglish();
        http = TestBed.inject(HttpTestingController);
        fixture = TestBed.createComponent(TriageRuleForm);
        fixture.detectChanges();
        http.expectOne('/api/v1/repositories').flush([repositorySummary(7, { displayName: 'payments-api' })]);
        http.expectOne('/api/v1/solutions').flush(SOLUTION_TREE);
        fixture.detectChanges();
    }

    /** A complete secret rule, as the motivating case of decision 0050 writes it. */
    function fillSecretRule(): void {
        form().type.set('secret');
        form().identifier.set('generic-api-key');
        form().path.set('src/test/**');
        form().repositoryId.set(7);
        form().chooseStatus('will_not_fix');
        form().comment.set('Placeholders written for the tests.');
        form().reviewDate.set(day(30));
        fixture.detectChanges();
    }

    it('takes the backlog’s filters: type, exact identifier and repository', () => {
        open({ type: 'secret', identifier: 'generic-api-key', repository_id: '7' });

        expect(form().type()).toBe('secret');
        expect(form().identifier()).toBe('generic-api-key');
        expect(form().scopeKind()).toBe('repository');
        expect(form().repositoryId()).toBe(7);
        expect(dom().querySelector<HTMLInputElement>('#rule-identifier')!.required).toBe(true);
    });

    it('takes a project, and drops a type or an id it cannot read', () => {
        open({ type: 'nonsense', project_id: '12', repository_id: 'abc' });

        expect(form().type()).toBeNull();
        expect(form().scopeKind()).toBe('project');
        expect(form().projectId()).toBe(12);
        // A project the reader sees only in part is refused by the server: it is not offered.
        expect(
            form()
                .scopes.proposableProjects()
                .map((project) => project.id)
        ).not.toContain(11);
        expect(
            form()
                .scopes.proposableProjects()
                .map((project) => project.id)
        ).toContain(12);
    });

    it('refuses a secret rule over every rule id or every path before the click', () => {
        open();
        fillSecretRule();
        expect(form().complete()).toBe(true);

        form().identifier.set('');
        fixture.detectChanges();
        expect(form().complete()).toBe(false);
        expect(dom().querySelector('[data-testid="rule-secret-identifier"]')).not.toBeNull();

        form().identifier.set('generic-api-key');
        form().path.set('**/*.properties');
        fixture.detectChanges();
        expect(form().complete()).toBe(false);
        expect(dom().querySelector('[data-testid="rule-secret-path"]')).not.toBeNull();
        expect(dom().querySelector('[data-testid="rule-secret-note"]')?.textContent).toContain('second person');
    });

    it('bounds the review date at 90 days for a secret rule and 365 for another', () => {
        open();
        fillSecretRule();
        form().reviewDate.set(day(120));
        fixture.detectChanges();
        expect(form().complete()).toBe(false);
        expect(dom().querySelector('[data-testid="rule-review-too-far"]')?.textContent).toContain('90 days');
        expect(dom().querySelector<HTMLInputElement>('#rule-review')!.max).toBe(day(90));

        form().type.set('sast');
        form().identifier.set('');
        form().path.set('**');
        fixture.detectChanges();
        expect(form().complete()).toBe(true);
        expect(dom().querySelector<HTMLInputElement>('#rule-review')!.max).toBe(day(365));
    });

    it('asks a tool key for a plugin’s findings, and a justification for not affected', () => {
        open();
        fillSecretRule();
        form().type.set('plugin');
        fixture.detectChanges();
        expect(dom().querySelector('#rule-tool')).not.toBeNull();
        expect(form().complete()).toBe(false);
        form().tool.set('plugin:acme-lint');
        expect(form().complete()).toBe(true);

        form().chooseStatus('not_affected');
        expect(form().complete()).toBe(false);
        form().justification.set('component_not_present');
        expect(form().complete()).toBe(true);
        // A justification chosen for not_affected does not leave with will_not_fix (decision 0041).
        form().chooseStatus('will_not_fix');
        expect(form().justification()).toBeNull();
    });

    it('proposes the rule as the server takes it, and opens its page', () => {
        open({ type: 'secret', identifier: 'generic-api-key', repository_id: '7' });
        const navigate = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
        fillSecretRule();
        form().path.set('  src/test/**  ');

        const submit = dom().querySelector('#rule-path')!.closest('form')!;
        submit.dispatchEvent(new Event('submit'));
        submit.dispatchEvent(new Event('submit'));
        const calls = http.match('/api/v1/triage-rules');
        expect(calls).toHaveLength(1);
        const body = calls[0].request.body as TriageRuleProposal;
        expect(body).toEqual({
            type: 'secret',
            identifier: 'generic-api-key',
            path: 'src/test/**',
            status: 'will_not_fix',
            comment: 'Placeholders written for the tests.',
            expiresAt: new Date(`${day(30)}T00:00:00`).toISOString(),
            repositoryId: 7
        });
        calls[0].flush(triageRule(31));

        expect(navigate).toHaveBeenCalledWith(['/triage-rules', 31]);
    });

    it('sends a project scope and no repository', () => {
        open({ project_id: '12' });
        fillSecretRule();
        form().scopeKind.set('project');
        form().submit();

        const body = http.expectOne('/api/v1/triage-rules').request.body as TriageRuleProposal;
        expect(body.projectId).toBe(12);
        expect('repositoryId' in body).toBe(false);
    });

    it('shows the server’s sentence when it refuses the rule', () => {
        open();
        fillSecretRule();
        form().submit();
        const refusal = {
            title: 'Bad Request',
            status: 400,
            detail: 'A secret rule is reviewed at most 90 days from today.'
        };
        http.expectOne('/api/v1/triage-rules').flush(refusal, { status: 400, statusText: 'Bad Request' });
        fixture.detectChanges();

        expect(dom().textContent).toContain('A secret rule is reviewed at most 90 days from today.');
        expect(form().busy()).toBe(false);
    });

    it('tells an auditor it cannot propose, rather than offering a form the server refuses', () => {
        open({}, 'AUDITOR');

        expect(dom().querySelector('form')).toBeNull();
        expect(dom().textContent).toContain('cannot propose a rule');
    });
});
