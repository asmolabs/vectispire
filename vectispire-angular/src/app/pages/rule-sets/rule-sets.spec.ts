import { provideHttpClient, withXhr } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { beforeEach, describe, expect, it } from 'vitest';
import { RuleSets } from './rule-sets';
import { asSchema, type AnswerOf } from '@/app/core/testing/contract';
import { I18nService } from '@/app/core/i18n/i18n.service';
import { useEnglish } from '@/app/core/testing/english';
import type { RuleSetsApi } from '@/app/core/api/rule-sets.api';

/** The coverage banner's read, as a covered estate answers it: the three lists are always sent. */
const COVERED = asSchema('Assessment', {
    state: 'COVERED',
    ruleFiles: 0,
    languagesWithRules: [],
    ecosystemsInEstate: [],
    uncovered: []
});

/** `POST /rule-sets/{id}/activate` and `/deactivate` answer bare maps; the client's declarations are their types. */
const ACTIVATED = { id: 1, contentHash: 'a1b2' } satisfies AnswerOf<RuleSetsApi['activateRuleSet']>;
const DEACTIVATED = { active: null } satisfies AnswerOf<RuleSetsApi['deactivateRuleSets']>;

/**
 * What the upstream catalogue's preview says before it is imported.
 *
 * **A grey square on the OWASP grid said two opposite things.** It is set when no installed rule
 * declares the category — which can mean "no scanner here knows how to look there", or "the rules
 * that do were never imported". Telling them apart meant importing first and looking afterwards,
 * the reverse of the order an operator wants: they choose what they import.
 *
 * The count is read from the rules themselves, by their own `metadata.owasp`, in the same pass as
 * the count by language.
 */
describe('the catalogue preview', () => {
    let fixture: ComponentFixture<RuleSets>;
    let http: HttpTestingController;

    const preview = (categories: Record<string, number>) =>
        asSchema('CataloguePreview', {
            upstream: 'opengrep/opengrep-rules',
            commit: '1c7e0f3a9b2d4e5f6a7b8c9d0e1f2a3b4c5d6e7f',
            licenceName: 'LGPL-2.1 with Commons Clause',
            licence: 'the full text',
            licence_sha256: 'abc123',
            languages: { generic: 257, java: 412, python: 388 },
            categories,
            gitleaksDuplicates: 202,
            // No figure for python: a language the map does not name counts nothing.
            auditRules: { generic: 3, java: 41 },
            lowConfidenceRules: { java: 17, generic: 0 }
        });

    beforeEach(async () => {
        TestBed.resetTestingModule();
        await TestBed.configureTestingModule({
            imports: [RuleSets],
            providers: [provideHttpClient(withXhr()), provideHttpClientTesting(), provideRouter([])]
        }).compileComponents();

        fixture = TestBed.createComponent(RuleSets);
        http = TestBed.inject(HttpTestingController);
        fixture.detectChanges();

        // What the screen asks for on its own at start-up.
        for (const request of http.match(() => true)) {
            request.flush(
                request.request.url.endsWith('/coverage') ? COVERED : asSchema('RuleSetListing', { ruleSets: [] })
            );
        }
        fixture.detectChanges();
    }, 20_000);

    function readCatalogue(categories: Record<string, number>): void {
        fixture.componentInstance.readCatalogue();
        http.expectOne('/api/v1/rule-sets/catalogue').flush(preview(categories));
        fixture.detectChanges();
    }

    it('names the Top 10 categories these rules declare, with their counts', () => {
        readCatalogue({ A03: 128, A01: 44, A10: 7 });

        // Sorted: two readings of the same catalogue must present the same list, and the order of
        // a JSON map is no guarantee.
        expect(fixture.componentInstance.catalogueView()!.categoryRows).toEqual([
            { id: 'A01', count: 44 },
            { id: 'A03', count: 128 },
            { id: 'A10', count: 7 }
        ]);

        const text = (fixture.nativeElement as HTMLElement).textContent;
        expect(text).toContain('A01 (44)');
        expect(text).toContain('A03 (128)');
    });

    /**
     * **The empty case is an answer, not a failure to display.** A catalogue in which no rule
     * declares a category will move no square of the grid — saying so avoids the import somebody
     * would make hoping otherwise.
     */
    it('says a catalogue that declares nothing will move no square', () => {
        readCatalogue({});

        expect(fixture.componentInstance.catalogueView()!.categoryRows).toEqual([]);
        // The key rather than the sentence, since the sentence now has two of them and this
        // harness renders keys unresolved. It is also the better assertion: a rewording of the
        // English does not break it, and a screen that stops rendering the empty branch does.
        expect((fixture.nativeElement as HTMLElement).textContent).toContain('rule_sets.owasp_none');
    });

    it('names the commit by its short form, and ticks each language as it is chosen', async () => {
        readCatalogue({});
        const page = fixture.nativeElement as HTMLElement;
        expect(page.textContent).toContain('1c7e0f3a9b2d');
        expect(page.textContent).not.toContain('1c7e0f3a9b2d4');

        const ticked = () =>
            ['generic', 'java', 'python'].filter(
                (name) => page.querySelector<HTMLInputElement>(`#lang-${name}`)?.checked === true
            );
        expect(ticked()).toEqual([]);

        fixture.componentInstance.choose('java', true);
        fixture.detectChanges();
        await fixture.whenStable();
        fixture.detectChanges();
        expect(ticked()).toEqual(['java']);
    });

    /**
     * **The rules that duplicate gitleaks are left out unless ticked** — the ports of its rules and
     * the `security/` secret rules one of its default rules covers. The secrets step already runs
     * them; imported as well, each leak comes back as a SAST twin that stays open once the secret is
     * triaged. The screen says so where it matters — once `generic` is chosen — and sends the
     * operator's choice, `false` unless they opt in. Asserted through the DOM and the request: a
     * component field set by hand proves nothing if the checkbox is not bound to it.
     */
    describe('the rules that duplicate gitleaks', () => {
        const duplicatesNote = () =>
            (fixture.nativeElement as HTMLElement).querySelector('[data-testid="gitleaks-duplicates"]');

        function fetchAs(): Record<string, unknown> {
            fixture.componentInstance.fetchCatalogue();
            const request = http.expectOne('/api/v1/rule-sets/catalogue');
            expect(request.request.method).toBe('POST');
            const body = request.request.body as Record<string, unknown>;
            request.flush(asSchema('Uploaded', { id: 7, ruleCount: 600, fileCount: 600 }));
            http.expectOne('/api/v1/rule-sets').flush(asSchema('RuleSetListing', { ruleSets: [] }));
            return body;
        }

        it('are said, with their count, only once generic is chosen', () => {
            readCatalogue({});
            expect(duplicatesNote()).toBeNull();

            fixture.componentInstance.choose('generic', true);
            fixture.detectChanges();

            expect(duplicatesNote()).not.toBeNull();
            expect(duplicatesNote()!.textContent).toContain('rule_sets.gitleaks_duplicates_note');
            expect(duplicatesNote()!.querySelector('input[type="checkbox"]')).not.toBeNull();
        });

        it('are left out by default', () => {
            readCatalogue({});
            fixture.componentInstance.choose('generic', true);
            fixture.detectChanges();

            expect(fetchAs()).toMatchObject({ languages: ['generic'], includeGitleaksDuplicates: false });
        });

        it('come in when the box is ticked', async () => {
            readCatalogue({});
            fixture.componentInstance.choose('generic', true);
            fixture.detectChanges();

            (duplicatesNote()!.querySelector('input[type="checkbox"]') as HTMLInputElement).click();
            fixture.detectChanges();
            await fixture.whenStable();

            expect(fetchAs()).toMatchObject({ includeGitleaksDuplicates: true });
        });

        it('are left out again when the catalogue is read anew', () => {
            readCatalogue({});
            fixture.componentInstance.includeGitleaksDuplicates = true;
            readCatalogue({});
            fixture.componentInstance.choose('generic', true);

            expect(fetchAs()).toMatchObject({ includeGitleaksDuplicates: false });
        });
    });

    /**
     * **The rules their authors mark as weak are left out unless ticked** — `subcategory: audit`,
     * which points at a construct to review, and `confidence: LOW`, whose match is often wrong. Each
     * imported is a source of false positives and a rule id that enters fingerprints. The note counts
     * them over the languages chosen — the catalogue's whole figure would announce rules nobody is
     * importing — and is absent when that count is nothing. Asserted through the DOM and the request.
     */
    describe('the audit and low-confidence rules', () => {
        const page = () => fixture.nativeElement as HTMLElement;
        const auditNote = () => page().querySelector('[data-testid="audit-rules"]');
        const lowNote = () => page().querySelector('[data-testid="low-confidence-rules"]');

        function fetchAs(): Record<string, unknown> {
            fixture.componentInstance.fetchCatalogue();
            const request = http.expectOne('/api/v1/rule-sets/catalogue');
            const body = request.request.body as Record<string, unknown>;
            request.flush(asSchema('Uploaded', { id: 7, ruleCount: 600, fileCount: 600 }));
            http.expectOne('/api/v1/rule-sets').flush(asSchema('RuleSetListing', { ruleSets: [] }));
            return body;
        }

        function choose(...languages: string[]): void {
            for (const language of languages) fixture.componentInstance.choose(language, true);
            fixture.detectChanges();
        }

        it('are counted over the chosen languages only, and not said at zero', () => {
            readCatalogue({});
            expect(auditNote()).toBeNull();
            expect(lowNote()).toBeNull();

            // python declares neither, generic only audit rules — its LOW figure is zero.
            choose('python');
            expect(auditNote()).toBeNull();
            expect(lowNote()).toBeNull();

            choose('generic');
            expect(fixture.componentInstance.catalogueView()!.auditChosen).toBe(3);
            expect(auditNote()).not.toBeNull();
            expect(lowNote()).toBeNull();

            choose('java');
            expect(fixture.componentInstance.catalogueView()!.auditChosen).toBe(44);
            expect(fixture.componentInstance.catalogueView()!.lowConfidenceChosen).toBe(17);
            expect(auditNote()!.textContent).toContain('rule_sets.audit_rules_note');
            expect(lowNote()!.textContent).toContain('rule_sets.low_confidence_rules_note');

            fixture.componentInstance.choose('java', false);
            fixture.detectChanges();
            expect(lowNote()).toBeNull();
        });

        it('say the sum for the chosen languages in words', () => {
            useEnglish();
            readCatalogue({});
            choose('generic', 'java');

            expect(auditNote()!.textContent).toContain('44 audit rules among the chosen languages are left out');
            expect(lowNote()!.textContent).toContain('17 low-confidence rules among the chosen languages');
        });

        it('are left out by default', () => {
            readCatalogue({});
            choose('java');

            expect(fetchAs()).toMatchObject({ includeAuditRules: false, includeLowConfidenceRules: false });
        });

        it('come in, each on its own, when its box is ticked', async () => {
            readCatalogue({});
            choose('java');
            (auditNote()!.querySelector('input[type="checkbox"]') as HTMLInputElement).click();
            fixture.detectChanges();
            await fixture.whenStable();
            expect(fetchAs()).toMatchObject({ includeAuditRules: true, includeLowConfidenceRules: false });

            readCatalogue({});
            choose('java');
            (lowNote()!.querySelector('input[type="checkbox"]') as HTMLInputElement).click();
            fixture.detectChanges();
            await fixture.whenStable();
            expect(fetchAs()).toMatchObject({ includeAuditRules: false, includeLowConfidenceRules: true });
        });

        it('are left out again when the catalogue is read anew', () => {
            readCatalogue({});
            fixture.componentInstance.includeAuditRules = true;
            fixture.componentInstance.includeLowConfidenceRules = true;
            readCatalogue({});
            choose('java');

            expect(fetchAs()).toMatchObject({ includeAuditRules: false, includeLowConfidenceRules: false });
        });
    });
});

/**
 * A rule-set change states the loss it accepts.
 *
 * **The server refuses a change that resolves open issues unless `acceptLosing` equals the count it
 * re-reads when it activates** (409 `rule-set-activation-loses-issues`). The screen's part is to send
 * the number the operator had in front of them — not a flag, not a retried guess — and, when the
 * backlog moved since the preview, to show the server's number and wait for a second click.
 * Asserted through the requests and the DOM: a component method that sends the right body proves
 * nothing if the button calls another one.
 */
describe('a rule-set change', () => {
    let fixture: ComponentFixture<RuleSets>;
    let http: HttpTestingController;

    const LOSES = 'urn:vectispire:problem:rule-set-activation-loses-issues';

    const summary = (id: number, name: string, isActive: boolean) =>
        asSchema('RuleSetSummary', {
            id,
            name,
            contentHash: 'a1b2c3d4e5f6a7b8',
            sizeBytes: '2048',
            ruleCount: 12,
            fileCount: 3,
            uploadedAt: '2026-09-01T10:00:00Z',
            uploadedBy: 'ciso',
            isActive,
            activationNote: null
        });

    const impact = (affectedIssues: number, losingIssues: string[]) =>
        asSchema('TriageImpact', { addedRules: 4, removedRules: 2, affectedIssues, losingIssues });

    const losesIssues = (affectedIssues: number, losingIssues: string[]) =>
        asSchema('RuleSetLosesIssuesProblem', {
            type: LOSES,
            title: 'Conflict',
            status: 409,
            detail: `${affectedIssues} open issues would resolve`,
            affectedIssues,
            losingIssues
        });

    beforeEach(async () => {
        TestBed.resetTestingModule();
        await TestBed.configureTestingModule({
            imports: [RuleSets],
            providers: [provideHttpClient(withXhr()), provideHttpClientTesting(), provideRouter([])]
        }).compileComponents();

        // Only the sentence under test is translated, so that its count is visible in the DOM.
        TestBed.inject(I18nService).translations.set({
            rule_sets: { backlog_changed: 'Backlog changed: {{count}} would now resolve.' }
        });
        fixture = TestBed.createComponent(RuleSets);
        http = TestBed.inject(HttpTestingController);
        fixture.detectChanges();

        for (const request of http.match(() => true)) {
            request.flush(
                request.request.url.endsWith('/coverage')
                    ? COVERED
                    : asSchema('RuleSetListing', {
                          ruleSets: [summary(1, 'incoming', false), summary(2, 'current', true)]
                      })
            );
        }
        fixture.detectChanges();
    }, 20_000);

    function click(label: string): void {
        const button = [...(fixture.nativeElement as HTMLElement).querySelectorAll('button')].find(
            (candidate) => candidate.textContent?.trim() === label
        );
        expect(button, `a button labelled ${label}`).toBeTruthy();
        button!.click();
        fixture.detectChanges();
    }

    function previewActivation(affected: number, losing: string[] = []): void {
        click('rule_sets.review_btn');
        http.expectOne('/api/v1/rule-sets/1/impact').flush(impact(affected, losing));
        fixture.detectChanges();
    }

    const text = () => (fixture.nativeElement as HTMLElement).textContent ?? '';
    const reload = () => http.expectOne('/api/v1/rule-sets').flush(asSchema('RuleSetListing', { ruleSets: [] }));

    it('activates with the count the preview showed', () => {
        previewActivation(3, ['java.sqli']);
        click('rule_sets.activate_btn');

        const request = http.expectOne('/api/v1/rule-sets/1/activate');
        expect(request.request.method).toBe('POST');
        expect(request.request.body).toMatchObject({ acceptLosing: 3 });
        request.flush(ACTIVATED);
        reload();
    });

    it('names each set by its short hash, and the first ten issues a change would resolve', () => {
        expect(text()).toContain('a1b2c3d4e5f6');
        expect(text()).not.toContain('a1b2c3d4e5f6a');

        const losing = Array.from({ length: 12 }, (_, index) => `rule.${index + 1}`);
        previewActivation(12, losing);
        expect(text()).toContain(losing.slice(0, 10).join(', '));
        expect(text()).not.toContain('rule.11');
    });

    it('sends no acceptance when the preview loses nothing', () => {
        previewActivation(0);
        click('rule_sets.activate_btn');

        const request = http.expectOne('/api/v1/rule-sets/1/activate');
        expect(Object.keys(request.request.body as object)).not.toContain('acceptLosing');
        request.flush(ACTIVATED);
        reload();
    });

    it('shows the count the backlog moved to, and accepts that one only on a second click', () => {
        previewActivation(3, ['java.sqli']);
        click('rule_sets.activate_btn');
        http.expectOne('/api/v1/rule-sets/1/activate').flush(losesIssues(5, ['java.sqli', 'java.xss']), {
            status: 409,
            statusText: 'Conflict'
        });
        fixture.detectChanges();

        expect(text()).toContain('Backlog changed: 5 would now resolve.');
        expect(text()).toContain('java.xss');
        // Never retried on the operator's behalf: the number is theirs to read.
        http.expectNone('/api/v1/rule-sets/1/activate');

        click('rule_sets.activate_btn');
        const again = http.expectOne('/api/v1/rule-sets/1/activate');
        expect(again.request.body).toMatchObject({ acceptLosing: 5 });
        again.flush(ACTIVATED);
        reload();
        fixture.detectChanges();
        expect(text()).not.toContain('Backlog changed');
    });

    it('shows any other refusal as the server words it, without asking for a new count', () => {
        previewActivation(3, ['java.sqli']);
        click('rule_sets.activate_btn');
        http.expectOne('/api/v1/rule-sets/1/activate').flush(
            { type: 'about:blank', title: 'Conflict', status: 409, detail: 'Another activation is under way.' },
            { status: 409, statusText: 'Conflict' }
        );
        fixture.detectChanges();

        expect(text()).toContain('Another activation is under way.');
        expect(text()).not.toContain('Backlog changed');
    });

    it('previews a deactivation and guards it the same way', () => {
        click('rule_sets.deactivate_btn');
        // The first click opens the preview; it deactivates nothing.
        http.expectNone('/api/v1/rule-sets/deactivate');
        http.expectOne('/api/v1/rule-sets/deactivate/impact').flush(impact(4, ['java.sqli']));
        fixture.detectChanges();

        click('rule_sets.deactivate_confirm_btn');
        const first = http.expectOne('/api/v1/rule-sets/deactivate');
        expect(first.request.body).toEqual({ acceptLosing: 4 });
        first.flush(losesIssues(6, ['java.sqli']), { status: 409, statusText: 'Conflict' });
        fixture.detectChanges();
        expect(text()).toContain('Backlog changed: 6 would now resolve.');

        click('rule_sets.deactivate_confirm_btn');
        const second = http.expectOne('/api/v1/rule-sets/deactivate');
        expect(second.request.body).toEqual({ acceptLosing: 6 });
        second.flush(DEACTIVATED);
        reload();
    });

    it('deactivates without an acceptance when nothing would resolve', () => {
        click('rule_sets.deactivate_btn');
        http.expectOne('/api/v1/rule-sets/deactivate/impact').flush(impact(0, []));
        fixture.detectChanges();

        click('rule_sets.deactivate_confirm_btn');
        const request = http.expectOne('/api/v1/rule-sets/deactivate');
        expect(request.request.body).toEqual({});
        request.flush(DEACTIVATED);
        reload();
    });
});

/** The files picked for an upload, counted: "1 file(s) selected" whatever the number, until now. */
describe('the picked rule files', () => {
    let fixture: ComponentFixture<RuleSets>;

    beforeEach(async () => {
        TestBed.resetTestingModule();
        await TestBed.configureTestingModule({
            imports: [RuleSets],
            providers: [provideHttpClient(withXhr()), provideHttpClientTesting(), provideRouter([])]
        }).compileComponents();
        useEnglish();
        fixture = TestBed.createComponent(RuleSets);
        fixture.detectChanges();
    }, 20_000);

    function said(picked: number, ignored: number): string {
        const page = fixture.componentInstance;
        page.picked.set(Array.from({ length: picked }, (_, index) => ({ name: `r${index}.yaml`, content: '' })));
        page.ignored.set(ignored);
        fixture.detectChanges();
        const line = [...(fixture.nativeElement as HTMLElement).querySelectorAll('p.m-0.text-sm')].find((p) =>
            p.textContent.includes('selected')
        );
        return (line?.textContent ?? '').replace(/\s+/g, ' ').trim();
    }

    it('says one file in the singular, and each count with its own noun', () => {
        expect(said(1, 2)).toBe('1 file selected. 2 files without a .yaml or .yml extension were ignored.');
        expect(said(3, 1)).toBe('3 files selected. 1 file without a .yaml or .yml extension was ignored.');
    });

    it('is a form requiring a name and files, and uploads once however often it is submitted', () => {
        const http = TestBed.inject(HttpTestingController);
        const page = fixture.componentInstance;
        const root = fixture.nativeElement as HTMLElement;
        expect(root.querySelector<HTMLInputElement>('#rule-set-name')!.required).toBe(true);
        expect(root.querySelector<HTMLInputElement>('#rule-set-files')!.required).toBe(true);

        const form = root.querySelector('#rule-set-name')!.closest('form')!;
        const uploads = () => http.match((call) => call.method === 'POST' && call.url === '/api/v1/rule-sets');
        page.name = 'house rules';
        form.dispatchEvent(new Event('submit'));
        expect(uploads().length).toBe(0);
        page.picked.set([{ name: 'r.yaml', content: 'rules: []' }]);
        form.dispatchEvent(new Event('submit'));
        form.dispatchEvent(new Event('submit'));
        expect(uploads().length).toBe(1);
    });
});
