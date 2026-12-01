import { provideHttpClient, withXhr } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { beforeEach, describe, expect, it } from 'vitest';
import { ScanProvenanceCard } from './scan-provenance';
import type { ScanProvenance } from '@/app/core/api.models';
import { asSchema } from '@/app/core/testing/contract';
import { useEnglish, useFrench } from '@/app/core/testing/english';

/**
 * The provenance card (decision 0049), read from the DOM: what an auditor sees is the point, and the
 * failures this card exists to avoid — a blank cell, a guessed value, an error shown as "nothing was
 * reported" — are all visible only there.
 */
describe('the provenance card', () => {
    let fixture: ComponentFixture<ScanProvenanceCard>;
    let http: HttpTestingController;

    const IMAGE_DIGEST = 'sha256:' + 'a'.repeat(64);
    const COMMIT = '3f9c2a1b7d4e5f60718293a4b5c6d7e8f9012345';

    const GRYPE = asSchema('ToolProvenance', {
        tool: 'grype',
        imageRef: 'anchore/grype:v0.87.0',
        imageDigest: IMAGE_DIGEST,
        toolVersion: '0.87.0',
        startedAt: '2026-11-30T09:15:02Z',
        endedAt: '2026-11-30T09:15:14.500Z',
        exitCode: 0,
        details: {
            database: { built: '2026-11-29T01:23:45Z', schemaVersion: 'v6.0.2', checksum: 'xxh64:1a2b3c4d' },
            databaseGeneration: 'grype-db-2026-11-29'
        },
        rawKept: true,
        rawSha256: 'b'.repeat(64),
        rawBytes: 2048,
        rawAbsentReason: null
    });

    const SEMGREP = asSchema('ToolProvenance', {
        tool: 'semgrep',
        imageRef: 'semgrep/semgrep:1.99.0',
        imageDigest: 'sha256:' + 'c'.repeat(64),
        toolVersion: '1.99.0',
        startedAt: '2026-11-30T09:15:15Z',
        endedAt: '2026-11-30T09:16:15Z',
        exitCode: 1,
        details: { rulesHash: 'rules-' + 'd'.repeat(12), ruleTreeSha256: 'e'.repeat(64), ruleTreeFiles: 40 },
        rawKept: true,
        rawSha256: 'f'.repeat(64),
        rawBytes: 512,
        rawAbsentReason: null
    });

    const GITLEAKS = asSchema('ToolProvenance', {
        tool: 'gitleaks',
        imageRef: 'zricethezav/gitleaks:v8.21.0',
        imageDigest: 'sha256:' + '1'.repeat(64),
        toolVersion: '8.21.0',
        startedAt: '2026-11-30T09:16:16Z',
        endedAt: '2026-11-30T09:16:18Z',
        exitCode: 1,
        details: { configSha256: '2'.repeat(64), redactedFields: ['Line', 'Match', 'Secret'] },
        rawKept: true,
        rawSha256: '3'.repeat(64),
        rawBytes: 300,
        rawAbsentReason: null
    });

    const REPORTED = asSchema('ScanProvenance', {
        scanId: 34,
        targetKind: 'repository',
        targetId: 5,
        targetName: 'Arm Libs Spring',
        branch: 'master',
        scannedCommit: COMMIT,
        imageDigest: null,
        reported: true,
        tools: [GRYPE, SEMGREP, GITLEAKS]
    });

    beforeEach(async () => {
        await TestBed.configureTestingModule({
            imports: [ScanProvenanceCard],
            providers: [provideHttpClient(withXhr()), provideHttpClientTesting()]
        }).compileComponents();
        useEnglish();

        fixture = TestBed.createComponent(ScanProvenanceCard);
        fixture.componentRef.setInput('scanId', 34);
        http = TestBed.inject(HttpTestingController);
        fixture.detectChanges();
    });

    const root = () => fixture.nativeElement as HTMLElement;
    const row = (tool: string) =>
        root().querySelector<HTMLElement>(`[data-testid="provenance-tool"][data-tool="${tool}"]`);
    const cell = (tool: string, testId: string) => row(tool)?.querySelector<HTMLElement>(`[data-testid="${testId}"]`);
    const squash = (text: string | null | undefined) => (text ?? '').replace(/\s+/g, ' ').trim();

    async function answer(body: ScanProvenance): Promise<void> {
        await Promise.resolve();
        http.expectOne('/api/v1/scans/34/provenance').flush(asSchema('ScanProvenance', body));
        fixture.detectChanges();
    }

    it('says it is loading until the answer comes', () => {
        expect(root().textContent).toContain('Loading');
        expect(root().querySelector('[data-testid="provenance-unreported"]')).toBeNull();
    });

    it('names the commit and gives one row per scanner, in the order they ran', async () => {
        await answer(REPORTED);

        expect(squash(root().querySelector('[data-testid="provenance-subject"]')?.textContent)).toBe(
            `Commit cloned: ${COMMIT}`
        );
        const tools = Array.from(root().querySelectorAll('[data-testid="provenance-tool"]')).map((one) =>
            one.getAttribute('data-tool')
        );
        expect(tools).toEqual(['grype', 'semgrep', 'gitleaks']);
        expect(root().querySelector('[data-testid="not-reported"]')).toBeNull();
    });

    it("shows each run's image, digest whole on hover, version, times, duration and exit code", async () => {
        await answer(REPORTED);

        expect(cell('grype', 'provenance-image')?.textContent).toContain('anchore/grype:v0.87.0');
        const digest = cell('grype', 'provenance-image-digest')?.querySelector('[title]');
        // Truncated by the stylesheet, whole in the text and the title: hovering shows it, copying takes it all.
        expect(digest?.getAttribute('title')).toBe(IMAGE_DIGEST);
        expect(digest?.textContent?.trim()).toBe(IMAGE_DIGEST);
        expect(squash(cell('grype', 'provenance-version')?.textContent)).toBe('0.87.0');
        const run = Array.from(cell('grype', 'provenance-run')?.querySelectorAll('div') ?? []).map((line) =>
            squash(line.textContent)
        );
        expect(run).toHaveLength(3);
        expect(run[0]).toMatch(/^30\/11\/2026 \d\d:15:02$/);
        expect(run[1]).toMatch(/^30\/11\/2026 \d\d:15:14$/);
        expect(run[2]).toBe('12.5 s');
        expect(squash(cell('grype', 'provenance-exit')?.textContent)).toBe('0');
        expect(squash(cell('semgrep', 'provenance-exit')?.textContent)).toBe('1');
    });

    it('names what each scanner read: the database, the rule set, the configuration, what was removed', async () => {
        await answer(REPORTED);

        const grype = squash(cell('grype', 'provenance-details')?.textContent);
        expect(grype).toMatch(/Database built: 29\/11\/2026 \d\d:23/);
        expect(grype).toContain('Database schema: v6.0.2');
        expect(grype).toContain('Database checksum: xxh64:1a2b3c4d');
        expect(grype).toContain('Database generation: grype-db-2026-11-29');

        const semgrep = squash(cell('semgrep', 'provenance-details')?.textContent);
        expect(semgrep).toContain('Rule set: rules-' + 'd'.repeat(12));
        expect(semgrep).toContain('Rules placed, SHA-256: ' + 'e'.repeat(64));
        expect(semgrep).toContain('Rule files: 40');

        const gitleaks = squash(cell('gitleaks', 'provenance-details')?.textContent);
        expect(gitleaks).toContain('Configuration, SHA-256: ' + '2'.repeat(64));
        expect(gitleaks).toContain('Fields removed: Line, Match, Secret');
    });

    it('reads a database described the newer way, nested under its status', async () => {
        await answer({
            ...REPORTED,
            tools: [
                {
                    ...GRYPE,
                    details: { database: { status: { built: '2026-11-28T02:00:00Z', schemaVersion: 'v6.1.0' } } }
                }
            ]
        });

        const grype = squash(cell('grype', 'provenance-details')?.textContent);
        expect(grype).toMatch(/Database built: 28\/11\/2026/);
        expect(grype).toContain('Database schema: v6.1.0');
    });

    it('says a kept raw output with its size and digest', async () => {
        await answer(REPORTED);

        const raw = cell('grype', 'provenance-raw');
        expect(raw?.getAttribute('data-kept')).toBe('true');
        const text = squash(raw?.textContent);
        expect(text).toContain('Kept');
        expect(text).not.toContain('Not kept');
        expect(text).toContain('2.0 KiB');
        expect(text).toContain('SHA-256: ' + 'b'.repeat(64));
    });

    /**
     * **Absent, with the reason, and the digest of what was read.** An output over the cap is not cut
     * short (decision 0049 §2): its digest and size stay, and the card says why the bytes are not there.
     */
    it('says why a raw output is not kept, and still gives the digest and size of what was read', async () => {
        await answer({
            ...REPORTED,
            tools: [
                {
                    ...GRYPE,
                    rawKept: false,
                    rawBytes: 40 * 1024 * 1024,
                    rawSha256: '9'.repeat(64),
                    rawAbsentReason: 'Over 16 MiB compressed: not stored, never cut short.'
                }
            ]
        });

        const raw = cell('grype', 'provenance-raw');
        expect(raw?.getAttribute('data-kept')).toBe('false');
        expect(squash(raw?.textContent)).toContain('Not kept');
        expect(squash(raw?.querySelector('[data-testid="provenance-raw-reason"]')?.textContent)).toBe(
            'Over 16 MiB compressed: not stored, never cut short.'
        );
        expect(squash(raw?.textContent)).toContain('40.0 MiB');
        expect(squash(raw?.textContent)).toContain('9'.repeat(64));
    });

    /**
     * **Every null says "not reported", and none is filled in.** A blank cell reads as an empty value; a
     * digest taken from the pinned configuration would say what Vectispire would run, not what ran. An
     * exit code of null is a run stopped before it exited — shown as such, never as 0.
     */
    it('says "not reported" for every value the executor did not report, and never guesses one', async () => {
        await answer({
            ...REPORTED,
            scannedCommit: null,
            tools: [
                {
                    ...GRYPE,
                    imageDigest: null,
                    toolVersion: null,
                    exitCode: null,
                    details: {},
                    rawKept: false,
                    rawSha256: null,
                    rawBytes: null,
                    rawAbsentReason: null
                },
                { ...SEMGREP, details: {} },
                { ...GITLEAKS, details: {} }
            ]
        });

        const notReported = (where: Element | null | undefined) =>
            where?.querySelectorAll('[data-testid="not-reported"]').length ?? 0;
        expect(notReported(root().querySelector('[data-testid="provenance-subject"]'))).toBe(1);
        expect(squash(cell('grype', 'provenance-image-digest')?.textContent)).toBe('not reported');
        expect(squash(cell('grype', 'provenance-version')?.textContent)).toBe('not reported');
        expect(squash(cell('grype', 'provenance-exit')?.textContent)).toBe('stopped before it exited');
        // Built and schema stay listed for Grype, each said unreported; the optional ones are left out.
        expect(notReported(cell('grype', 'provenance-details'))).toBe(2);
        expect(squash(cell('grype', 'provenance-details')?.textContent)).not.toContain('checksum');
        expect(squash(cell('grype', 'provenance-raw-reason')?.textContent)).toBe('not reported');
        expect(squash(cell('grype', 'provenance-raw')?.textContent)).not.toContain('SHA-256');
        expect(notReported(cell('semgrep', 'provenance-details'))).toBe(2);
        expect(notReported(cell('gitleaks', 'provenance-details'))).toBe(1);
        // Nothing blank: the version cell of a known value carries it, of an unknown one the sentence.
        expect(squash(cell('semgrep', 'provenance-version')?.textContent)).toBe('1.99.0');
    });

    it('names the image digest pulled, for an image scan', async () => {
        await answer({
            ...REPORTED,
            targetKind: 'container',
            scannedCommit: null,
            imageDigest: IMAGE_DIGEST,
            tools: [GRYPE]
        });

        expect(squash(root().querySelector('[data-testid="provenance-subject"]')?.textContent)).toBe(
            `Image digest pulled: ${IMAGE_DIGEST}`
        );
    });

    /**
     * **Absent is not empty** (decision 0007). An agent older than 1.0.0-rc.3 reports nothing, and the
     * card says so in one sentence — an empty table under it would read as "no scanner ran".
     */
    it('says in one sentence that the executor reported nothing, rather than showing an empty table', async () => {
        await answer({ ...REPORTED, scannedCommit: null, reported: false, tools: [] });

        expect(root().querySelector('[data-testid="provenance-unreported"]')?.textContent).toContain(
            'agent older than 1.0.0-rc.3'
        );
        expect(root().querySelector('table')).toBeNull();
        expect(root().querySelector('[data-testid="provenance-no-tools"]')).toBeNull();
        expect(root().querySelector('[data-testid="not-reported"]')).toBeNull();
    });

    it('says that no scanner ran when the executor reported a scan without one', async () => {
        await answer({ ...REPORTED, tools: [] });

        expect(root().querySelector('[data-testid="provenance-no-tools"]')).not.toBeNull();
        expect(root().querySelector('[data-testid="provenance-unreported"]')).toBeNull();
        expect(root().querySelector('table')).toBeNull();
    });

    /** A failed read is an error, in the server's words — never the "nothing reported" sentence. */
    it("shows a failed read as an error in the server's words, not as nothing reported", async () => {
        await Promise.resolve();
        http.expectOne('/api/v1/scans/34/provenance').flush(
            { title: 'Internal Server Error', status: 500, detail: 'The evidence store is unavailable.' },
            { status: 500, statusText: 'Internal Server Error' }
        );
        fixture.detectChanges();

        expect(root().querySelector('[data-testid="provenance-error"]')?.textContent).toContain(
            'The evidence store is unavailable.'
        );
        expect(root().querySelector('[data-testid="provenance-unreported"]')).toBeNull();
        expect(root().querySelector('[data-testid="provenance-no-tools"]')).toBeNull();
        expect(root().textContent).not.toContain('Loading');
    });

    it('falls back on its own sentence when the server gives no explanation', async () => {
        await Promise.resolve();
        http.expectOne('/api/v1/scans/34/provenance').error(new ProgressEvent('error'), { status: 0 });
        fixture.detectChanges();

        expect(root().querySelector('[data-testid="provenance-error"]')?.textContent).toContain(
            'The provenance of this scan could not be read.'
        );
    });

    it('asks again for the next scan, and the earlier answer cannot land on it', async () => {
        await Promise.resolve();
        const first = http.expectOne('/api/v1/scans/34/provenance');
        fixture.componentRef.setInput('scanId', 35);
        fixture.detectChanges();
        await Promise.resolve();
        http.expectOne('/api/v1/scans/35/provenance').flush(
            asSchema('ScanProvenance', { ...REPORTED, scanId: 35, scannedCommit: 'f'.repeat(40) })
        );
        if (!first.cancelled) first.flush(REPORTED);
        fixture.detectChanges();

        expect(first.cancelled).toBe(true);
        expect(root().textContent).toContain('f'.repeat(40));
        expect(root().textContent).not.toContain(COMMIT);
    });

    it('speaks French to a French reader, decimal mark and spacing included', async () => {
        useFrench();
        await answer(REPORTED);

        expect(squash(root().querySelector('[data-testid="provenance-subject"]')?.textContent)).toBe(
            `Commit cloné : ${COMMIT}`
        );
        expect(squash(cell('grype', 'provenance-run')?.textContent)).toContain('12,5 s');
        expect(squash(cell('grype', 'provenance-raw')?.textContent)).toContain('Conservée');
        expect(squash(cell('grype', 'provenance-raw')?.textContent)).toContain('2,0 Kio');
    });
});
