import { DatePipe } from '@angular/common';
import { Component, computed, effect, inject, input, signal, untracked, ChangeDetectionStrategy } from '@angular/core';
import { RouterLink } from '@angular/router';
import { ButtonModule } from '@openng/optimus-ui/button';
import { CardModule } from '@openng/optimus-ui/card';
import { MessageModule } from '@openng/optimus-ui/message';
import { TableModule } from '@openng/optimus-ui/table';
import { TagModule } from '@openng/optimus-ui/tag';
import { ScansApi } from '../../core/api/scans.api';
import { I18nService } from '../../core/i18n/i18n.service';
import { LatestRequest } from '../../core/latest-request';
import { messageOf } from '../../core/api-error';
import type { PluginRefusal, ScanDetail, ScanSummary } from '../../core/api.models';
import { keyFor } from '../../core/i18n/literal-keys';
import { LastScanTag } from '../../shared/last-scan';
import { RuleCoverageBanner } from '../../shared/rule-coverage-banner';
import { ScanDocuments, type ScanDocument } from '../../shared/scan-documents';
import { findingTypeLabel, findingTypeOptions, isToolProvenance } from '../../shared/finding-types';
import type { FindingTypeOption } from '../../shared/finding-types';

import { TranslatePipe } from '../../core/i18n/translate.pipe';
import { SeverityLabelPipe, severityTone } from '@/app/shared/severity';
import { LocalNumberPipe } from '@/app/core/i18n/local-number.pipe';
import { SessionStore } from '../../core/session.store';
import { ScanProvenanceCard } from './scan-provenance';

/**
 * Why a plugin's report was refused, through literal keys (decision 0019): the tag used to build
 * `'scans.plugin_refusal.' + refusal`, which the i18n check could not see. A reason this client does
 * not know — or none — still reads as a refusal, never as a key path.
 */
export const PLUGIN_REFUSAL_KEYS = {
    unsigned: 'scans.plugin_refusal.unsigned',
    signature_unverified: 'scans.plugin_refusal.signature_unverified',
    registry_authentication_required: 'scans.plugin_refusal.registry_authentication_required'
} as const satisfies Record<PluginRefusal, string>;

/**
 * Which built-in steps looked at the tree (decision 0032). `unrecorded` is a scan from before the
 * control plane kept it — never "examined nothing", which is `recorded` with an empty `examined`.
 */
export type Examination =
    { state: 'unrecorded' } | { state: 'recorded'; examined: FindingTypeOption[]; notExamined: FindingTypeOption[] };

@Component({
    selector: 'app-scan-detail',
    imports: [
        DatePipe,
        RouterLink,
        ButtonModule,
        CardModule,
        MessageModule,
        TableModule,
        TagModule,
        LastScanTag,
        TranslatePipe,
        RuleCoverageBanner,
        SeverityLabelPipe,
        LocalNumberPipe,
        ScanProvenanceCard
    ],
    changeDetection: ChangeDetectionStrategy.Eager,
    templateUrl: './scan-detail.html'
})
export class ScanDetailPage {
    private readonly scanDocuments = inject(ScanDocuments);
    private readonly scansApi = inject(ScansApi);
    private readonly i18n = inject(I18nService);
    private readonly session = inject(SessionStore);

    /**
     * The detail's request. Following a link from one scan to another keeps this screen and only
     * changes `id`: without cancelling, the first scan's answer could land after the second's and
     * put scan 34's findings under the address of scan 35.
     */
    private readonly detailRequest = new LatestRequest();

    readonly id = input.required<string>();
    readonly scan = signal<ScanDetail | null>(null);
    readonly error = signal<string | null>(null);

    /**
     * Who takes a scan's evidence bundle (decision 0049 §4): the roles that take a project's export, by
     * the same rule. The platform governor sees the button disabled with the reason, as on the project's
     * export, rather than collecting a 403 or going looking for a permission.
     */
    readonly takesEvidence = this.session.takesExports;
    readonly evidenceBusy = signal(false);
    readonly evidenceError = signal<string | null>(null);

    /**
     * What the page shows of the scan, worked out per scan or language rather than by a method per
     * binding on every pass: its duration in seconds, what it examined, each plugin's refusal in
     * words and its manifest digest shortened, each finding's type in words and its tint. Spread
     * rather than wrapped, so the rows still read as the outcomes and findings they are; `t` reads
     * the bundle's signal, so a switch recomputes the words.
     */
    readonly view = computed(() => {
        const detail = this.scan();
        if (!detail) return null;
        return {
            detail,
            seconds: detail.scan.durationMs ? Math.round(detail.scan.durationMs / 100) / 10 : null,
            examination: this.examination(detail),
            plugins: detail.plugins.map((outcome) => ({
                ...outcome,
                refusalLabel: this.refusalLabel(outcome.refusal),
                shortDigest: shortDigest(outcome.manifestDigest)
            })),
            findings: detail.findings.map((finding) => ({
                ...finding,
                typeLabel: findingTypeLabel(this.i18n, finding.type),
                tone: severityTone(finding.severity)
            }))
        };
    });

    constructor() {
        // An `effect` rather than a call in the constructor: signal inputs are not bound yet
        // at that point, and reading `id()` there raises NG0950 — the screen sat on "Loading…"
        // and said nothing. The effect also has the right property for free: it follows
        // navigation from one scan to the next without leaving the screen.
        effect(() => {
            const id = Number(this.id());
            if (Number.isFinite(id)) untracked(() => this.load(id));
        });
    }

    private refusalLabel(refusal: string | null): string {
        return this.i18n.t(keyFor(PLUGIN_REFUSAL_KEYS, refusal) ?? 'scans.plugin_state.refused');
    }

    /**
     * What the scan examined, or null where there is nothing to say: a scan still waiting or running
     * has examined nothing yet, and one that failed before running shows its error instead.
     *
     * **Null from the server is "not recorded", and it is said.** Read as an empty list, a scan from
     * before the upgrade would show every step as not examined — telling an assessor that a tree was
     * never searched for secrets, when nothing wrote down whether it was.
     */
    private examination(detail: ScanDetail): Examination | null {
        const recorded = detail.examinedTypes;
        if (recorded === null || recorded === undefined) {
            return detail.scan.status === 'completed' ? { state: 'unrecorded' } : null;
        }
        const builtIn = findingTypeOptions(this.i18n).filter((option) => !isToolProvenance(option.value));
        const known = new Set(builtIn.map((option) => option.value));
        return {
            state: 'recorded',
            // A name this screen does not know yet is shown raw rather than dropped: it did examine.
            examined: [
                ...builtIn.filter((option) => recorded.includes(option.value)),
                ...recorded.filter((type) => !known.has(type)).map((type) => ({ value: type, label: type }))
            ],
            notExamined: builtIn.filter((option) => !recorded.includes(option.value))
        };
    }

    downloadSbom(id: number): void {
        this.download('sbom', id);
    }

    /**
     * The three documents a scan produces and nobody could obtain.
     *
     * <p><b>The in-toto attestation and the two VEX documents were computed, served, and offered
     * nowhere.</b> They are precisely the pieces an assessor asks for from a scan: what produced
     * this result, and what the publisher says about each vulnerability. Three typed client methods
     * existed and were called by nothing; they are removed in favour of the path that suits a
     * download, the one the SBOM already takes.
     */
    downloadAttestation(id: number): void {
        this.download('attestation', id);
    }

    downloadCsaf(id: number): void {
        this.download('csaf', id);
    }

    downloadCycloneDx(id: number): void {
        this.download('cyclonedx', id);
    }

    /**
     * The scan's signed evidence bundle. Unlike the documents above, a refusal is said: the bundle is
     * the one a reader may be refused while seeing the scan (403 for the governor), and a click that
     * silently produced nothing would read as a broken button.
     */
    downloadEvidence(id: number): void {
        this.evidenceBusy.set(true);
        this.evidenceError.set(null);
        this.scanDocuments.save('evidence', id).subscribe({
            next: () => this.evidenceBusy.set(false),
            error: (response: unknown) => {
                this.evidenceBusy.set(false);
                const status = (response as { status?: number } | null)?.status;
                this.evidenceError.set(
                    this.i18n.t(
                        status === 404
                            ? 'scans.error_evidence_not_found'
                            : status === 403
                              ? 'scans.error_evidence_refused'
                              : 'scans.error_evidence'
                    )
                );
            }
        });
    }

    private download(kind: ScanDocument, id: number): void {
        this.scanDocuments.save(kind, id).subscribe();
    }

    /**
     * When a waiting scan may be claimed again, or null: only for a scan still `pending` whose
     * `notBefore` is ahead. Past it, the scan is simply queued — saying "retry at" a moment already
     * gone would read as a scan stuck on a schedule.
     *
     * <p><b>Left a method the template calls</b>, unlike the rest of the page: it reads the clock, and
     * a computed would keep a moment that has passed on screen until the scan itself changed.
     */
    retryAt(scan: ScanSummary, now: number = Date.now()): string | null {
        if (scan.status !== 'pending' || !scan.notBefore) return null;
        const at = Date.parse(scan.notBefore);
        return Number.isFinite(at) && at > now ? scan.notBefore : null;
    }

    private load(id: number): void {
        // The previous scan is cleared first: left in place, it would stay on screen under the new
        // address until the answer came — or for good, if the new one failed beside its error.
        this.scan.set(null);
        this.error.set(null);
        this.evidenceError.set(null);
        this.detailRequest.run(this.scansApi.scan(id), {
            next: (detail) => this.scan.set(detail),
            // A 404 keeps the screen's own sentence — "no such scan" is the whole answer, and a
            // refusal has to read as an absence; any other failure carries the server's detail.
            error: (response: unknown) =>
                this.error.set(
                    (response as { status?: number } | null)?.status === 404
                        ? this.i18n.t('scans.error_not_found')
                        : messageOf(response, this.i18n.t('scans.error_load'))
                )
        });
    }
}

/** A digest shortened like an image's: enough to compare two scans, not enough to crush a row. */
function shortDigest(digest: string | null): string {
    return digest ? digest.slice(0, 12) : '—';
}
